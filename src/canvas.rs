use crate::state::wide_null;
use std::mem::{size_of, zeroed};
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC, DeleteObject, DrawTextW,
    GdiFlush, SelectObject, SetBkMode, SetTextColor, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DIB_RGB_COLORS, DT_CENTER,
    DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK,
    FF_MODERN, FIXED_PITCH, HBITMAP, HDC, HFONT, HGDIOBJ, OUT_DEFAULT_PRECIS, SRCCOPY,
    TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const LOGO_80_BGRA: &[u8] = include_bytes!("../assets/logo_80.bgra");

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
    pub h1: HFONT,
    pub h2: HFONT,
    pub h3: HFONT,
    pub body: HFONT,
    pub body_bold: HFONT,
    pub small: HFONT,
    pub small_bold: HFONT,
    pub stat_num: HFONT,
}

impl FontBank {
    pub fn create(scale: f32) -> Self {
        let s = |px: i32| -> i32 { -((px as f32 * scale).round() as i32) };
        // Consolas monospace font gives authentic crisp Neo-Pixel / 8-Bit Cyber-Arcade character with full Cyrillic
        Self {
            h1: make_pixel_font(s(21), 700),
            h2: make_pixel_font(s(16), 700),
            h3: make_pixel_font(s(14), 700),
            body: make_pixel_font(s(13), 400),
            body_bold: make_pixel_font(s(13), 700),
            small: make_pixel_font(s(11), 400),
            small_bold: make_pixel_font(s(11), 700),
            stat_num: make_pixel_font(s(25), 700),
        }
    }
}

impl Drop for FontBank {
    fn drop(&mut self) {
        unsafe {
            for f in [
                self.h1,
                self.h2,
                self.h3,
                self.body,
                self.body_bold,
                self.small,
                self.small_bold,
                self.stat_num,
            ] {
                if !f.is_null() {
                    DeleteObject(f as HGDIOBJ);
                }
            }
        }
    }
}

fn make_pixel_font(height: i32, weight: i32) -> HFONT {
    unsafe {
        let face = wide_null("Consolas");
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
            CLEARTYPE_QUALITY as u32,
            (FIXED_PITCH | FF_MODERN) as u32,
            face.as_ptr(),
        )
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub enum TextAlign {
    Left,
    Center,
    Right,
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

pub fn query_current_ram_mb() -> f32 {
    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }
    type K32GetProcessMemoryInfoFn =
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut ProcessMemoryCounters, u32) -> i32;

    unsafe {
        let k32 = GetModuleHandleW(wide_null("kernel32.dll").as_ptr());
        if !k32.is_null() {
            if let Some(f) = GetProcAddress(k32, b"K32GetProcessMemoryInfo\0".as_ptr()) {
                let get_mem: K32GetProcessMemoryInfoFn = std::mem::transmute(f);
                let mut pmc: ProcessMemoryCounters = zeroed();
                pmc.cb = size_of::<ProcessMemoryCounters>() as u32;
                if get_mem(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
                    return (pmc.working_set_size as f32) / (1024.0 * 1024.0);
                }
            }
        }
    }
    0.0
}

pub struct OffscreenCanvas {
    pub width: i32,
    pub height: i32,
    pub mem_dc: HDC,
    dib_bmp: HBITMAP,
    old_bmp: HGDIOBJ,
    pixels_ptr: *mut u32,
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
        })
    }

    fn pixels_mut(&mut self) -> &mut [u32] {
        unsafe {
            std::slice::from_raw_parts_mut(self.pixels_ptr, (self.width * self.height) as usize)
        }
    }

    /// Fills a retro-modern OLED dark canvas with subtle CRT scanlines and tactical pixel grid dots.
    pub fn clear_neo_pixel_bg(&mut self, base_rgb: u32, scan_rgb: u32, dot_rgb: u32, grid_step: i32) {
        let w = self.width as usize;
        let h = self.height as usize;
        let step = grid_step.max(12) as usize;
        let c_base = 0xFF00_0000 | base_rgb;
        let c_scan = 0xFF00_0000 | scan_rgb;
        let c_dot = 0xFF00_0000 | dot_rgb;
        let buf = self.pixels_mut();

        for y in 0..h {
            let row_col = if y % 3 == 0 { c_scan } else { c_base };
            let row = &mut buf[y * w..(y + 1) * w];
            row.fill(row_col);
            if y % step == 0 {
                let mut x = 0;
                while x < w {
                    row[x] = c_dot;
                    x += step;
                }
            }
        }
    }

    pub fn fill_rect(&mut self, r: RectI, rgb: u32) {
        let x0 = r.x.clamp(0, self.width) as usize;
        let y0 = r.y.clamp(0, self.height) as usize;
        let x1 = (r.x + r.w).clamp(0, self.width) as usize;
        let y1 = (r.y + r.h).clamp(0, self.height) as usize;
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let stride = self.width as usize;
        let solid = 0xFF00_0000 | rgb;
        let buf = self.pixels_mut();
        for y in y0..y1 {
            buf[y * stride + x0..y * stride + x1].fill(solid);
        }
    }

    /// Draws an authentic Modern 8-Bit / 16-Bit Stepped-Chamfer Pixel Panel:
    /// - Crisp stepped pixel corners (`cut` pixels, quantized to `px_unit` pixel blocks — ZERO blurry round gradients!)
    /// - Solid `px_unit`-thick pixel border
    /// - Optional bottom tactile arcade shadow lip & glowing neon corner L-brackets!
    pub fn draw_pixel_panel(
        &mut self,
        r: RectI,
        px_unit: i32,
        steps: i32,
        fill_rgb: u32,
        border_rgb: u32,
        corner_bracket_opt: Option<u32>,
    ) {
        if r.w <= 4 || r.h <= 4 {
            return;
        }
        let u = px_unit.max(1);
        let cut = (steps.max(0) * u).min(r.w / 3).min(r.h / 3);

        let w = self.width;
        let h = self.height;
        let stride = w as usize;
        let c_fill = 0xFF00_0000 | fill_rgb;
        let c_bord = 0xFF00_0000 | border_rgb;
        let buf = self.pixels_mut();

        let y_start = r.y.max(0);
        let y_end = (r.y + r.h).min(h);

        for py in y_start..y_end {
            let ly = py - r.y;
            let dist_y = ly.min(r.h - 1 - ly);
            // Quantize corner staircase to `u`-pixel blocks for crisp 8-bit geometry!
            let inset = if dist_y < cut {
                ((cut - 1 - dist_y) / u + 1) * u
            } else {
                0
            };

            let row_x0 = (r.x + inset).clamp(0, w) as usize;
            let row_x1 = (r.x + r.w - inset).clamp(0, w) as usize;
            if row_x0 >= row_x1 {
                continue;
            }

            let row_slice = &mut buf[(py as usize) * stride..((py as usize) + 1) * stride];

            if dist_y < u {
                // Top or bottom horizontal border bar
                row_slice[row_x0..row_x1].fill(c_bord);
            } else {
                // Determine previous row's inset to close staircase corner steps cleanly
                let prev_dist_y = dist_y - 1;
                let prev_inset = if prev_dist_y < cut {
                    ((cut - 1 - prev_dist_y) / u + 1) * u
                } else {
                    0
                };
                let side_thick = ((prev_inset - inset).max(0) + u) as usize;

                row_slice[row_x0..row_x1].fill(c_fill);
                let lb_end = (row_x0 + side_thick).min(row_x1);
                row_slice[row_x0..lb_end].fill(c_bord);
                let rb_start = row_x1.saturating_sub(side_thick).max(row_x0);
                row_slice[rb_start..row_x1].fill(c_bord);
            }
        }

        // Optional glowing neon tactical corner ticks (modern cyber-arcade accent)
        if let Some(acc_rgb) = corner_bracket_opt {
            let arm = (u * 5).min(r.w / 4).min(r.h / 4);
            let t = u;
            // Top-left & Top-right accent ticks along top border
            self.fill_rect(RectI::new(r.x + cut, r.y, arm, t), acc_rgb);
            self.fill_rect(RectI::new(r.x + r.w - cut - arm, r.y, arm, t), acc_rgb);
            // Bottom-left & Bottom-right accent ticks along bottom border
            self.fill_rect(RectI::new(r.x + cut, r.y + r.h - t, arm, t), acc_rgb);
            self.fill_rect(
                RectI::new(r.x + r.w - cut - arm, r.y + r.h - t, arm, t),
                acc_rgb,
            );
        }
    }

    /// Draws an 8-Bit Mechanical Arcade Toggle Switch (`[ ON ■ ]` / `[ ■ OFF ]`).
    pub fn draw_8bit_switch(&mut self, r: RectI, px_unit: i32, checked: bool, hovered: bool) {
        let u = px_unit.max(1);
        let (track_bg, border) = if checked {
            (if hovered { 0x093D22 } else { 0x062B18 }, 0x00FF66)
        } else {
            (if hovered { 0x1A2330 } else { 0x111720 }, 0x334155)
        };

        self.draw_pixel_panel(r, u, 1, track_bg, border, None);

        let pad = u * 2;
        let knob_h = (r.h - pad * 2).max(u * 3);
        let knob_w = (r.w / 2 - pad).max(knob_h);
        let knob_x = if checked {
            r.x + r.w - pad - knob_w
        } else {
            r.x + pad
        };
        let knob_r = RectI::new(knob_x, r.y + pad, knob_w, knob_h);
        let knob_col = if checked { 0x00FF66 } else { 0x475569 };
        self.fill_rect(knob_r, knob_col);

        // Crisp 8-bit mechanical grip slit inside the thumb block
        let slit_w = u;
        let slit_h = (knob_h - u * 2).max(u);
        let slit_col = if checked { 0x041F10 } else { 0x1E293B };
        self.fill_rect(
            RectI::new(
                knob_r.x + knob_r.w / 2 - slit_w / 2,
                knob_r.y + u,
                slit_w,
                slit_h,
            ),
            slit_col,
        );
    }

    /// High-contrast alpha-blended blit of our 80x80 frameless Falcon emblem.
    pub fn blit_brand_logo(&mut self, dst_x: i32, dst_y: i32, dst_size: i32) {
        if dst_size <= 0 || LOGO_80_BGRA.len() < 80 * 80 * 4 {
            return;
        }
        let stride = self.width as usize;
        let w = self.width;
        let h = self.height;
        let buf = self.pixels_mut();

        for dy in 0..dst_size {
            let py = dst_y + dy;
            if py < 0 || py >= h {
                continue;
            }
            let sy = (((dy as f32 + 0.5) * 80.0) / (dst_size as f32))
                .floor()
                .clamp(0.0, 79.0) as usize;

            for dx in 0..dst_size {
                let px = dst_x + dx;
                if px < 0 || px >= w {
                    continue;
                }
                let sx = (((dx as f32 + 0.5) * 80.0) / (dst_size as f32))
                    .floor()
                    .clamp(0.0, 79.0) as usize;

                let off = (sy * 80 + sx) * 4;
                let a = LOGO_80_BGRA[off + 3];
                if a > 0 {
                    let b = LOGO_80_BGRA[off] as u32;
                    let g = LOGO_80_BGRA[off + 1] as u32;
                    let r = LOGO_80_BGRA[off + 2] as u32;
                    let src_rgb = (r << 16) | (g << 8) | b;
                    let idx = (py as usize) * stride + (px as usize);
                    buf[idx] = alpha_blend_px(buf[idx], src_rgb, a);
                }
            }
        }
    }

    /// Renders a crisp 8x8 pixel-art icon scaled by integer `px_scale` (`2x` or `3x`).
    pub fn draw_pixel_icon_8(&mut self, x: i32, y: i32, px_scale: i32, rows: &[u8; 8], rgb: u32) {
        let s = px_scale.max(1);
        for (ry, &bits) in rows.iter().enumerate() {
            for rx in 0..8 {
                if (bits & (0x80 >> rx)) != 0 {
                    self.fill_rect(RectI::new(x + (rx as i32) * s, y + (ry as i32) * s, s, s), rgb);
                }
            }
        }
    }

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
                TextAlign::Right => DT_RIGHT,
            };
            let flags = if multiline {
                h_flag | DT_WORDBREAK | DT_NOPREFIX
            } else {
                h_flag | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX
            };
            DrawTextW(self.mem_dc, wide.as_ptr(), wide.len() as i32, &mut rc, flags);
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
