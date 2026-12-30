//! Everything the main window draws: title bar, tabs, pages and the status bar.
//! Pages only read state and register clickable areas; the actions live in `gui.rs`.

use super::*;
use crate::canvas::{mix, Fade, FontBank, OffscreenCanvas, Strip, TextAlign};
use crate::lang::Lang;
use crate::setup::{is_installed_copy, VERSION};
use windows_sys::Win32::Graphics::Gdi::HFONT;

pub const BG: u32 = 0x202020;
pub const LINE: u32 = 0x3A3A3A;
const PANEL: u32 = 0x282828;
const CARD: u32 = 0x2F2F2F;
const CARD_HOVER: u32 = 0x363636;
const CONTROL: u32 = 0x3A3A3A;
const CONTROL_HOVER: u32 = 0x464646;
const CONTROL_LINE: u32 = 0x4A4A4A;
const SELECTED: u32 = 0x22333D;
const ACCENT: u32 = 0x4DBFFE;
const ACCENT_HOVER: u32 = 0x7ACFFF;
const ON_ACCENT: u32 = 0x04202F;
const THUMB: u32 = 0x5A5A5A;
const TEXT: u32 = 0xF3F3F3;
const TEXT_MID: u32 = 0xB6B9BF;
const TEXT_DIM: u32 = 0x92969D;
const AMBER: u32 = 0xF0B955;
const RED: u32 = 0xFF8080;
const GREEN: u32 = 0x74CF8B;

// Codes shared by Segoe Fluent Icons and Segoe MDL2 Assets.
const I_HOME: &str = "\u{E80F}";
const I_SHIELD: &str = "\u{EA18}";
const I_HISTORY: &str = "\u{E81C}";
const I_SETTINGS: &str = "\u{E713}";
const I_MINIMIZE: &str = "\u{E921}";
const I_MAXIMIZE: &str = "\u{E922}";
const I_RESTORE: &str = "\u{E923}";
const I_CLOSE: &str = "\u{E8BB}";
const I_DELETE: &str = "\u{E74D}";
const I_WARNING: &str = "\u{E7BA}";
const I_INFO: &str = "\u{E946}";

#[derive(Clone, Copy, PartialEq)]
enum Style {
    Normal,
    Accent,
    Danger,
}

struct Ui<'a> {
    c: &'a mut OffscreenCanvas,
    f: &'a FontBank,
    scale: f32,
    mouse: (i32, i32),
    clip: Option<RectI>,
    hits: Vec<HitRegion>,
    rows: Vec<IncidentRowHit>,
    switches: Vec<SwitchShot>,
    tab_line: RectI,
    wave_place: Option<RectI>,
    icons: Vec<IconShot>,
    /// So much longer the scrolling part is drawn than it is on the window.
    extra: i32,
}

impl<'a> Ui<'a> {
    fn new(c: &'a mut OffscreenCanvas, f: &'a FontBank, scale: f32, mouse: (i32, i32)) -> Self {
        Self {
            c,
            f,
            scale,
            mouse,
            clip: None,
            hits: Vec::with_capacity(64),
            rows: Vec::new(),
            switches: Vec::new(),
            tab_line: RectI::default(),
            wave_place: None,
            icons: Vec::new(),
            extra: 0,
        }
    }

    fn s(&self, v: i32) -> i32 {
        (v as f32 * self.scale).round() as i32
    }

    fn line(&self) -> i32 {
        self.s(1).max(1)
    }

    fn set_clip(&mut self, r: Option<RectI>) {
        self.clip = r;
        self.c.set_clip(r);
    }

    fn visible(&self, r: RectI) -> RectI {
        self.clip.map_or(r, |c| r.intersect(&c))
    }

    fn hover(&self, r: RectI) -> bool {
        self.visible(r).contains(self.mouse.0, self.mouse.1)
    }

    fn hit(&mut self, r: RectI, action: UiAction) {
        let rect = self.visible(r);
        if rect.w > 0 && rect.h > 0 {
            self.hits.push(HitRegion { rect, action });
        }
    }

    fn text(&mut self, text: &str, r: RectI, font: HFONT, rgb: u32) {
        self.c.draw_text(text, r, font, rgb, TextAlign::Left, false);
    }

    fn centered(&mut self, text: &str, r: RectI, font: HFONT, rgb: u32) {
        self.c.draw_text(text, r, font, rgb, TextAlign::Center, false);
    }

    fn card(&mut self, r: RectI, fill: u32, border: u32) {
        let (radius, line) = (self.s(8), self.line());
        self.c.draw_box(r, radius, line, fill, border);
    }

    fn button_width(&mut self, label: &str) -> i32 {
        self.c.text_width(label, self.f.body) + self.s(28)
    }

    fn button(&mut self, r: RectI, label: &str, style: Style, action: UiAction) {
        let hov = self.hover(r);
        let (fill, border, text) = match style {
            Style::Accent if hov => (ACCENT_HOVER, ACCENT_HOVER, ON_ACCENT),
            Style::Accent => (ACCENT, ACCENT, ON_ACCENT),
            _ => (
                if hov { CONTROL_HOVER } else { CONTROL },
                CONTROL_LINE,
                if style == Style::Danger { RED } else { TEXT },
            ),
        };
        let (radius, line) = (self.s(5), self.line());
        self.c.draw_box(r, radius, line, fill, border);
        self.centered(label, r, self.f.body, text);
        self.hit(r, action);
    }

    /// Button whose right edge is at `right`; returns the left edge of the free space.
    fn button_right(&mut self, right: i32, y: i32, label: &str, style: Style, action: UiAction) -> i32 {
        let w = self.button_width(label);
        self.button(RectI::new(right - w, y, w, self.s(32)), label, style, action);
        right - w - self.s(8)
    }

    /// An icon that moves under the mouse and when its button is clicked.
    fn live_icon(&mut self, button: RectI, at: RectI, glyph: &'static str, small: bool, color: u32, hovered: bool) {
        let size = self.s(24);
        let cell = RectI::new(at.x + (at.w - size) / 2, at.y + (at.h - size) / 2, size, size);
        let under = self.c.pixel(cell.x, cell.y);
        let on_page = self.clip.is_some();
        let shot = IconShot { cell, button: self.visible(button), clip: self.clip, glyph, small, under, color, hovered, on_page };
        self.c.draw_icon(cell, self.f, glyph, small, pose(glyph, f32::from(u8::from(hovered)), 0.0, self.scale), color);
        self.icons.push(shot);
    }

    fn icon_button(&mut self, r: RectI, glyph: &'static str, action: UiAction) {
        let hov = self.hover(r);
        if hov {
            let radius = self.s(5);
            self.c.fill_round_rect(r, radius, CONTROL_HOVER);
        }
        self.live_icon(r, r, glyph, false, if hov { TEXT } else { TEXT_MID }, hov);
        self.hit(r, action);
    }

    fn switch(&mut self, right: i32, mid_y: i32, on: bool, hov: bool) -> RectI {
        let (w, h) = (self.s(40), self.s(20));
        let r = RectI::new(right - w, mid_y - h / 2, w, h);
        let shot = SwitchShot { rect: r, clip: self.clip, on, hovered: hov };
        draw_switch(self.c, &shot, if on { 1.0 } else { 0.0 }, self.scale);
        self.switches.push(shot);
        r
    }

    /// Title and explanation on the left of a card; `right` is where the text must end.
    fn two_lines(&mut self, r: RectI, right: i32, title: &str, desc: &str) {
        let x = r.x + self.s(16);
        let w = right - x;
        let top = r.y + (r.h - self.s(42)) / 2;
        self.text(title, RectI::new(x, top, w, self.s(22)), self.f.body, TEXT);
        self.text(desc, RectI::new(x, top + self.s(22), w, self.s(20)), self.f.small, TEXT_MID);
    }

    fn switch_row(&mut self, area: RectI, y: i32, title: &str, desc: &str, on: bool, act: UiAction) -> i32 {
        let r = RectI::new(area.x, y, area.w, self.s(60));
        let hov = self.hover(r);
        self.card(r, if hov { CARD_HOVER } else { CARD }, LINE);
        let sw = self.switch(r.x + r.w - self.s(16), r.y + r.h / 2, on, hov);
        self.two_lines(r, sw.x - self.s(16), title, desc);
        self.hit(r, act);
        y + r.h + self.s(6)
    }

    fn button_row(&mut self, area: RectI, y: i32, title: &str, desc: &str, label: &str, act: UiAction) -> i32 {
        let r = RectI::new(area.x, y, area.w, self.s(60));
        self.card(r, CARD, LINE);
        let by = r.y + (r.h - self.s(32)) / 2;
        let left = self.button_right(r.x + r.w - self.s(14), by, label, Style::Normal, act);
        self.two_lines(r, left - self.s(8), title, desc);
        y + r.h + self.s(6)
    }

    fn heading(&mut self, area: RectI, y: i32, text: &str) -> i32 {
        self.text(text, RectI::new(area.x, y, area.w, self.s(24)), self.f.heading, TEXT);
        y + self.s(32)
    }

    /// Page title with an optional segmented switch next to it.
    fn page_head(&mut self, inner: RectI, title: &str, pages: &[(&str, View)], view: View) {
        let h = self.s(36);
        let tw = self.c.text_width(title, self.f.title);
        self.text(title, RectI::new(inner.x, inner.y, tw + self.s(8), h), self.f.title, TEXT);
        if pages.is_empty() {
            return;
        }
        let (pad, radius, line) = (self.s(3), self.s(6), self.line());
        let widths: Vec<i32> = pages.iter().map(|(l, _)| self.button_width(l)).collect();
        let x0 = inner.x + tw + self.s(20);
        let total = widths.iter().sum::<i32>() + pad * 2;
        self.c.draw_box(RectI::new(x0, inner.y + self.s(2), total, h - self.s(2)), radius, line, CARD, LINE);
        let mut x = x0 + pad;
        for ((label, target), w) in pages.iter().zip(widths) {
            let r = RectI::new(x, inner.y + self.s(2) + pad, w, h - self.s(2) - pad * 2);
            let (on, hov) = (*target == view, self.hover(r));
            if on || hov {
                let inner_radius = self.s(4);
                self.c.fill_round_rect(r, inner_radius, if on { 0x484848 } else { CARD_HOVER });
            }
            self.centered(label, r, self.f.body, if on { TEXT } else { TEXT_MID });
            self.hit(r, UiAction::SwitchView(*target));
            x += w;
        }
    }
}

/// How an icon lies: `hover` goes from 0 to 1 as the mouse comes to it, `click` from 0 to 1 after a
/// click. At both ends of a click it looks the same.
fn pose(glyph: &str, hover: f32, click: f32, scale: f32) -> Pose {
    let press = (click * std::f32::consts::PI).sin();
    let mut pose = Pose { angle: 0.0, scale: 1.0 - 0.16 * press, dy: 0.0 };
    match glyph {
        I_SETTINGS => (pose.angle, pose.scale) = (90.0 * hover + 180.0 * click, 1.0),
        I_HISTORY => (pose.angle, pose.scale) = (-40.0 * hover - 360.0 * click, 1.0),
        I_CLOSE => pose.angle = 90.0 * hover,
        I_HOME => {
            pose.dy = -1.5 * hover * scale;
            pose.scale += 0.06 * hover;
        }
        I_MINIMIZE => pose.dy = 2.0 * hover * scale,
        I_DELETE => {
            pose.angle = 14.0 * (hover * std::f32::consts::TAU).sin();
            pose.scale += 0.08 * hover;
        }
        _ => pose.scale += 0.14 * hover,
    }
    pose
}

/// Where the scroll bar can be taken hold of.
pub fn scroll_bar(motion: &Motion, scale: f32) -> RectI {
    let a = motion.area;
    RectI::new(a.x + a.w, a.y, (19.0 * scale).round() as i32, a.h)
}

/// The handle of the scroll bar at a scroll position.
pub fn thumb(motion: &Motion, position: f32, scale: f32) -> RectI {
    let (a, content_h) = (motion.area, motion.content_h.max(1));
    let max_scroll = (content_h - a.h).max(1) as f32;
    let s = |v: f32| (v * scale).round() as i32;
    let h = (a.h * a.h / content_h).max(s(32.0)).min(a.h);
    let y = a.y + ((a.h - h) as f32 * (position / max_scroll).clamp(0.0, 1.0)).round() as i32;
    let w = s(if motion.bar_hot || motion.drag.is_some() { 8.0 } else { 4.0 });
    RectI::new(a.x + a.w + s(9.0) - w / 2, y, w, h)
}

fn draw_thumb(canvas: &mut OffscreenCanvas, motion: &Motion, position: f32, scale: f32) {
    let r = thumb(motion, position, scale);
    let color = if motion.drag.is_some() { 0x8A8A8A } else if motion.bar_hot { 0x727272 } else { THUMB };
    canvas.fill_round_rect(r, r.w / 2, color);
}

/// `at` is 0 when off, 1 when on, and between them while the knob is on its way.
fn draw_switch(canvas: &mut OffscreenCanvas, shot: &SwitchShot, at: f32, scale: f32) {
    let s = |v: i32| (v as f32 * scale).round() as i32;
    let (r, hov) = (shot.rect, shot.hovered);
    let knob = s(if hov { 14 } else { 12 });
    let pad = (r.h - knob) / 2;
    let accent = if hov { ACCENT_HOVER } else { ACCENT };
    let fill = mix(if hov { CARD_HOVER } else { PANEL }, accent, at);
    canvas.draw_box(r, r.h / 2, s(1).max(1), fill, mix(TEXT_DIM, accent, at));
    let x = r.x + pad + ((r.w - pad * 2 - knob) as f32 * at).round() as i32;
    canvas.fill_round_rect(RectI::new(x, r.y + pad, knob, knob), knob / 2, mix(TEXT_MID, ON_ACCENT, at));
}

fn plural(n: usize, one: &str, few: &str, many: &str) -> String {
    let word = match (n % 10, n % 100) {
        (_, 11..=14) => many,
        (1, _) => one,
        (2..=4, _) => few,
        _ => many,
    };
    format!("{n} {word}")
}

fn status_color(status: &IncidentStatus) -> u32 {
    match status {
        IncidentStatus::Terminated => GREEN,
        IncidentStatus::Suspended => AMBER,
        IncidentStatus::AlertOnly => TEXT_MID,
        IncidentStatus::UnfrozenTrusted => ACCENT,
        IncidentStatus::ActionFailed(_) => RED,
    }
}

/// Draws what the window shows now. Returns the part that has to be drawn again for the next
/// picture, or `None` when everything has come to rest.
pub fn next_picture(
    maximized: bool,
    canvas: &mut OffscreenCanvas,
    fade: &mut Option<Fade>,
    strip: &mut Option<Strip>,
    fonts: &FontBank,
    scale: f32,
) -> Option<RectI> {
    let whole = RectI::new(0, 0, canvas.width, canvas.height);
    let state = GUI_STATE.get()?;
    let mut st = state.lock().ok()?;
    if STALE.swap(false, Ordering::Relaxed) || !canvas.is_drawn {
        // A page that scrolls has no time for fading.
        let animated = canvas.is_drawn && animations_on() && st.motion.glide.is_none();
        *strip = None;
        let opened = st.motion.opened.take();
        let (old_switches, old_line) = (std::mem::take(&mut st.motion.switches), st.motion.tab_line);
        let old_icons = std::mem::take(&mut st.motion.icons);
        drop(st);
        // A page on its way goes on from where it started, only its goal is a new picture.
        let before = fade.take().filter(|f| animated && opened.is_none() && f.slide.is_some());
        let (from, since) = match before {
            Some(old) => (old.from, Some((old.slide, old.since))),
            None => (if animated { canvas.snapshot() } else { Vec::new() }, None),
        };
        let panel = render_window(maximized, canvas, fonts, scale);
        st = state.lock().ok()?;
        let m = &mut st.motion;
        if animated {
            *fade = Fade::new(from, canvas.snapshot(), canvas.width);
        } else {
            m.sliding.clear();
        }
        if let Some(f) = fade {
            if let Some((slide, since)) = since {
                (f.slide, f.since, f.rect) = (slide, since, whole);
            } else if let Some(side) = opened {
                (f.slide, f.rect) = (Some((panel, side * 14.0 * scale)), whole);
                m.tab_line_from = Some(old_line).filter(|old| *old != m.tab_line && old.w > 0);
            } else {
                for new in &m.switches {
                    if old_switches.iter().any(|old| old.rect == new.rect && old.on != new.on) {
                        m.sliding.retain(|(place, _)| *place != new.rect);
                        m.sliding.push((new.rect, Instant::now()));
                    }
                }
            }
        } else {
            m.tab_line_from = None;
        }
        if animated {
            for new in &m.icons {
                let same = |cell: RectI, glyph: &str| cell == new.cell && glyph == new.glyph;
                let Some(old) = old_icons.iter().find(|old| same(old.cell, old.glyph) && old.hovered != new.hovered) else {
                    continue;
                };
                let mut motion = IconMotion::still(old);
                if let Some(at) = m.lively.iter().position(|l| same(l.cell, l.glyph)) {
                    let before = m.lively.swap_remove(at);
                    (motion.from, motion.clicked) = (before.hover(), before.clicked);
                }
                motion.to = f32::from(u8::from(new.hovered));
                m.lively.push(motion);
            }
        } else {
            m.lively.clear();
        }
    }

    let m = &mut st.motion;
    let mut moving = None;
    let mut also = |r: RectI| moving = Some(moving.map_or(r, |m: RectI| m.union(&r)));
    let mut page_moves = false;
    if m.glide.is_some() {
        if fade.take().is_some() {
            // Cut short: the picture has to be the finished one.
            drop(st);
            render_window(maximized, canvas, fonts, scale);
            st = state.lock().ok()?;
        }
        page_moves = true;
        if let Some(part) = scroll_on(&mut st, canvas, strip, fonts, scale) {
            also(part);
        }
    }
    let m = &mut st.motion;
    if let Some(f) = fade {
        let t = progress(f.since, if f.slide.is_some() { PAGE_TIME } else { SHORT_TIME });
        canvas.draw_fade(f, t);
        let between = |a: i32, b: i32| (a as f32 + (b - a) as f32 * t).round() as i32;
        if let Some(from) = m.tab_line_from {
            let to = m.tab_line;
            canvas.fill_rect(from, BG);
            canvas.fill_rect(to, BG);
            let line = RectI::new(between(from.x, to.x), to.y, between(from.w, to.w), to.h);
            canvas.fill_round_rect(line, line.h / 2, ACCENT);
        }
        if t < 1.0 {
            // The emblem moves along with the page.
            page_moves = f.slide.is_some();
            also(f.rect);
        } else {
            m.tab_line_from = None;
            *fade = None;
        }
    }
    let shots = &m.icons;
    m.lively.retain(|motion| {
        let Some(shot) = shots.iter().find(|s| s.cell == motion.cell && s.glyph == motion.glyph) else {
            return false;
        };
        let moves = motion.since.elapsed() < HOVER_TIME || motion.clicked.is_some_and(|at| at.elapsed() < CLICK_TIME);
        if shot.on_page && page_moves {
            return moves;
        }
        let color_at = progress(motion.since, SHORT_TIME);
        let click = motion.clicked.map_or(0.0, |at| settle(at, CLICK_TIME));
        canvas.set_clip(shot.clip);
        canvas.fill_rect(shot.cell, mix(motion.under, shot.under, color_at));
        let pose = pose(shot.glyph, motion.hover(), if click < 1.0 { click } else { 0.0 }, scale);
        canvas.draw_icon(shot.cell, fonts, shot.glyph, shot.small, pose, mix(motion.color, shot.color, color_at));
        canvas.set_clip(None);
        if moves {
            also(shot.cell);
        }
        moves
    });
    for (place, since) in m.sliding.iter().filter(|_| !page_moves) {
        if let Some(shot) = m.switches.iter().find(|shot| shot.rect == *place) {
            let t = progress(*since, SHORT_TIME);
            canvas.set_clip(shot.clip);
            canvas.fill_rect(shot.rect, if shot.hovered { CARD_HOVER } else { CARD });
            draw_switch(canvas, shot, if shot.on { t } else { 1.0 - t }, scale);
            canvas.set_clip(None);
            if t < 1.0 {
                also(shot.rect);
            }
        }
    }
    m.sliding.retain(|(_, since)| since.elapsed() < SHORT_TIME + SHORT_TIME);
    if let (Some(place), Some(since), false) = (m.wave_place, m.wave_since, page_moves) {
        canvas.set_clip(Some(place));
        canvas.fill_rect(place, CARD);
        emblem(canvas, place, scale, Some(since));
        canvas.set_clip(None);
        if since.elapsed() < WAVE_TIME {
            also(place);
        }
    }
    moving
}

/// Moves the scrolling page on and draws it. Returns what will change next, or `None` while the
/// scroll bar is held still.
fn scroll_on(
    st: &mut GuiRuntimeState,
    canvas: &mut OffscreenCanvas,
    strip: &mut Option<Strip>,
    fonts: &FontBank,
    scale: f32,
) -> Option<RectI> {
    let (area, max) = (st.motion.area, st.max_scroll as f32);
    let mut glide = st.motion.glide?;
    glide.target = glide.target.clamp(0.0, max);
    let held = st.motion.drag.is_some();
    if held && st.motion.follow {
        (glide.position, glide.speed) = (glide.target, 0.0);
    }
    // Over long distances the middle is left out: nobody could read it anyway.
    let most = (3000.0 * scale).max(area.h as f32);
    glide.position = glide.position.clamp(glide.target - most, glide.target + most).clamp(0.0, max);
    let (low, high) = (glide.position.min(glide.target), glide.position.max(glide.target));
    let covers = |s: &Strip| s.area == area && low >= s.from as f32 && high <= (s.from + s.rows - area.h) as f32;
    if !strip.as_ref().is_some_and(covers) {
        let from = (low as i32 - area.h).max(0);
        let to = (high.ceil() as i32 + area.h).min(st.max_scroll);
        *strip = render_strip(canvas, st.view, fonts, scale, from, (to - from).max(1));
        glide.at = Instant::now();
    }
    // A pause, such as for drawing the strip, must not become a jump.
    glide.step(glide.at.elapsed().as_secs_f32().min(0.025));
    glide.at = Instant::now();
    st.scroll = glide.position.round() as i32;
    canvas.draw_strip(strip.as_ref()?, glide.position);
    let bar = scroll_bar(&st.motion, scale);
    canvas.fill_rect(bar, PANEL);
    draw_thumb(canvas, &st.motion, glide.position, scale);

    let arrived = glide.position == glide.target;
    st.motion.glide = Some(glide);
    if arrived && held {
        return None;
    }
    if arrived {
        st.motion.glide = None;
        // Once more in full, with what is under the mouse now.
        STALE.store(true, Ordering::Relaxed);
    }
    Some(area.union(&bar))
}

/// Draws the scrolling part of the page alone, from scroll position `from` on and `extra` longer
/// than it is on the window.
fn render_strip(window: &OffscreenCanvas, view: View, fonts: &FontBank, scale: f32, from: i32, extra: i32) -> Option<Strip> {
    let ctx = GUI_CTX.get()?;
    let (w, h) = (window.width, window.height);
    let mut canvas = unsafe { OffscreenCanvas::new(window.mem_dc, w, h + extra)? };
    canvas.fill_rect(RectI::new(0, 0, w, h + extra), PANEL);
    let mut ui = Ui::new(&mut canvas, fonts, scale, (-1, -1));
    ui.extra = extra;
    let (_, inner) = layout(&ui, w, h);
    let (area, _) = page(&mut ui, ctx, view, inner, from);
    ui.set_clip(None);
    let all = canvas.snapshot();
    let mut pixels = Vec::with_capacity((area.w * area.h) as usize);
    for y in area.y..area.y + area.h {
        let at = (y * w + area.x) as usize;
        pixels.extend_from_slice(&all[at..at + area.w as usize]);
    }
    Some(Strip { pixels, area: RectI::new(area.x, area.y, area.w, area.h - extra), from, rows: area.h })
}

/// The panel that holds the page, and the part of it that is written on.
fn layout(ui: &Ui, w: i32, h: i32) -> (RectI, RectI) {
    let m = ui.s(12);
    let top = ui.s(88);
    let panel = RectI::new(m, top, w - m * 2, h - top - ui.s(44));
    let pad = ui.s(20);
    (panel, RectI::new(panel.x + pad, panel.y + ui.s(16), panel.w - pad * 2, panel.h - ui.s(28)))
}

fn page(ui: &mut Ui, ctx: &Arc<AppContext>, view: View, inner: RectI, scroll: i32) -> (RectI, i32) {
    match view {
        View::Welcome => welcome(ui, ctx, inner, scroll),
        View::Overview => overview(ui, ctx, inner, scroll),
        View::Apps => apps(ui, ctx, inner, scroll),
        View::Traps => traps(ui, ctx, inner, scroll),
        View::Journal => journal(ui, ctx, inner, scroll),
        View::General => general(ui, ctx, inner, scroll),
        View::Trusted => trusted(ui, ctx, inner, scroll),
        View::Checks => checks(ui, inner, scroll),
    }
}

/// Draws the whole window at rest; returns the part that belongs to the page.
pub fn render_window(maximized: bool, canvas: &mut OffscreenCanvas, fonts: &FontBank, scale: f32) -> RectI {
    let (Some(ctx), Some(st_lock)) = (GUI_CTX.get(), GUI_STATE.get()) else {
        return Default::default();
    };
    let (view, mouse, scroll, flash) = {
        let Ok(st) = st_lock.lock() else {
            return Default::default();
        };
        let flash = st.flash.as_ref().map(|(text, _)| text.clone());
        (st.view, (st.mouse_x, st.mouse_y), st.scroll, flash)
    };
    let (w, h) = (canvas.width, canvas.height);
    let mut ui = Ui::new(canvas, fonts, scale, mouse);
    ui.set_clip(None);
    ui.c.fill_rect(RectI::new(0, 0, w, h), BG);

    title_bar(&mut ui, w, maximized);
    tabs(&mut ui, view);

    let (panel, inner) = layout(&ui, w, h);
    ui.card(panel, PANEL, LINE);
    let (area, content_h) = page(&mut ui, ctx, view, inner, scroll);
    ui.set_clip(None);

    let max_scroll = (content_h - area.h).max(0);
    if let Ok(mut st) = st_lock.lock() {
        (st.motion.area, st.motion.content_h) = (area, content_h);
        if max_scroll > 0 {
            draw_thumb(ui.c, &st.motion, scroll as f32, scale);
        }
    }

    let line = ui.line();
    let inside = RectI::new(panel.x + line, panel.y + ui.s(8), panel.w - line * 2, panel.h - ui.s(16));

    status_bar(&mut ui, ctx, w, h);
    if let Some(msg) = flash {
        toast(&mut ui, panel, &msg);
    }

    ui.c.is_drawn = true;
    let (hits, rows) = (ui.hits, ui.rows);
    let (switches, tab_line, wave_place, icons) = (ui.switches, ui.tab_line, ui.wave_place, ui.icons);
    if let Ok(mut st) = st_lock.lock() {
        st.hit_regions = hits;
        st.incident_rows = rows;
        st.max_scroll = max_scroll;
        st.motion.switches = switches;
        st.motion.tab_line = tab_line;
        st.motion.wave_place = wave_place;
        st.scroll = st.scroll.min(max_scroll);
        st.motion.icons = icons;
    }
    inside
}

/// The emblem in the middle of `place`, with a wave going out from it.
fn emblem(canvas: &mut OffscreenCanvas, place: RectI, scale: f32, wave_since: Option<Instant>) {
    let s = |v: f32| v * scale;
    if let Some(since) = wave_since.filter(|at| at.elapsed() < WAVE_TIME) {
        let t = 1.0 - (1.0 - since.elapsed().as_secs_f32() / WAVE_TIME.as_secs_f32()).max(0.0).powi(3);
        canvas.draw_ring(place, s(24.0 + 15.0 * t), s(2.0), ACCENT, (1.0 - t) * 0.7);
    }
    let size = s(52.0).round() as i32;
    canvas.draw_logo(place.x + (place.w - size) / 2, place.y + (place.h - size) / 2, size);
}

fn title_bar(ui: &mut Ui, w: i32, maximized: bool) {
    let h = ui.s(40);
    let (x, y, size) = (ui.s(14), ui.s(10), ui.s(24));
    ui.c.draw_logo(x, y, size);
    ui.text("Vigil", RectI::new(ui.s(48), ui.s(2), ui.s(240), h), ui.f.body, TEXT);

    let bw = ui.s(46);
    let max_icon = if maximized { I_RESTORE } else { I_MAXIMIZE };
    for (i, (glyph, action)) in [
        (I_CLOSE, UiAction::WinClose),
        (max_icon, UiAction::WinMaximizeRestore),
        (I_MINIMIZE, UiAction::WinMinimize),
    ]
    .into_iter()
    .enumerate()
    {
        let r = RectI::new(w - bw * (i as i32 + 1), 0, bw, ui.s(34));
        let hov = ui.hover(r);
        if hov {
            ui.c.fill_rect(r, if i == 0 { 0xC42B1C } else { CONTROL });
        }
        ui.live_icon(r, r, glyph, true, TEXT, hov);
        ui.hit(r, action);
    }
}

fn tabs(ui: &mut Ui, view: View) {
    let mut x = ui.s(12);
    for (label, icon, target, active) in [
        ("Обзор", I_HOME, View::Overview, view == View::Overview),
        ("Защита", I_SHIELD, View::Apps, matches!(view, View::Apps | View::Traps)),
        ("Журнал", I_HISTORY, View::Journal, view == View::Journal),
        (
            "Настройки",
            I_SETTINGS,
            View::General,
            matches!(view, View::General | View::Trusted | View::Checks),
        ),
    ] {
        let tw = ui.c.text_width(label, ui.f.body);
        let r = RectI::new(x, ui.s(44), tw + ui.s(50), ui.s(36));
        let hov = ui.hover(r);
        if hov {
            let radius = ui.s(5);
            ui.c.fill_round_rect(r, radius, 0x2D2D2D);
        }
        let color = if active { TEXT } else { TEXT_MID };
        ui.live_icon(r, RectI::new(r.x + ui.s(8), r.y, ui.s(24), r.h), icon, false, color, hov);
        ui.text(label, RectI::new(r.x + ui.s(38), r.y, tw + ui.s(4), r.h), ui.f.body, color);
        if active {
            let bar = RectI::new(r.x + ui.s(10), r.y + r.h - ui.s(1), r.w - ui.s(20), ui.s(3));
            ui.c.fill_round_rect(bar, bar.h / 2, ACCENT);
            ui.tab_line = bar;
        }
        ui.hit(r, UiAction::SwitchView(target));
        x += r.w + ui.s(4);
    }
}

fn status_bar(ui: &mut Ui, ctx: &Arc<AppContext>, w: i32, h: i32) {
    let bar_h = ui.s(44);
    let y = h - bar_h;
    let on = ctx.config.read().map(|c| c.protection_enabled).unwrap_or(true);
    let dot = ui.s(8);
    let x = ui.s(20);
    ui.c.fill_round_rect(
        RectI::new(x, y + (bar_h - dot) / 2, dot, dot),
        dot / 2,
        if on { GREEN } else { AMBER },
    );
    let label = if on { "Защита включена" } else { "Защита на паузе" };
    ui.text(label, RectI::new(x + ui.s(16), y, ui.s(220), bar_h), ui.f.small, TEXT_MID);

    let (label, color) = if ctx.is_elevated {
        ("Администратор", ACCENT)
    } else {
        ("Обычные права", TEXT_MID)
    };
    let tw = ui.c.text_width(label, ui.f.small);
    let pw = tw + ui.s(44);
    let pill = RectI::new(w - ui.s(14) - pw, y + ui.s(9), pw, ui.s(26));
    let hov = !ctx.is_elevated && ui.hover(pill);
    let line = ui.line();
    ui.c.draw_box(pill, pill.h / 2, line, if hov { CONTROL } else { BG }, if ctx.is_elevated { 0x2F6F92 } else { CONTROL_LINE });
    ui.centered(I_SHIELD, RectI::new(pill.x + ui.s(8), pill.y, ui.s(20), pill.h), ui.f.icon_small, color);
    ui.text(label, RectI::new(pill.x + ui.s(30), pill.y, tw + ui.s(4), pill.h), ui.f.small, color);
    if !ctx.is_elevated {
        ui.hit(pill, UiAction::ElevateAdmin);
    }
}

fn toast(ui: &mut Ui, panel: RectI, msg: &str) {
    let tw = ui.c.text_width(msg, ui.f.body);
    let w = (tw + ui.s(64)).min(panel.w - ui.s(24));
    let h = ui.s(46);
    let r = RectI::new(panel.x + panel.w - w - ui.s(12), panel.y + panel.h - h - ui.s(12), w, h);
    ui.card(r, 0x25292E, CONTROL_LINE);
    ui.centered(I_INFO, RectI::new(r.x + ui.s(10), r.y, ui.s(28), r.h), ui.f.icon, ACCENT);
    ui.text(msg, RectI::new(r.x + ui.s(44), r.y, r.w - ui.s(56), r.h), ui.f.body, TEXT);
}

/// Area below the page title; everything drawn in it scrolls and is clipped.
fn scroll_area(ui: &mut Ui, inner: RectI, head: i32) -> RectI {
    let head = ui.s(head);
    let area = RectI::new(inner.x, inner.y + head, inner.w, inner.h - head + ui.extra);
    ui.set_clip(Some(area));
    area
}

fn welcome(ui: &mut Ui, ctx: &Arc<AppContext>, inner: RectI, scroll: i32) -> (RectI, i32) {
    let cfg = ctx.config.read().unwrap().clone();
    let area = scroll_area(ui, inner, 0);
    let start = area.y - scroll;
    let logo = ui.s(52);
    ui.c.draw_logo(area.x, start + ui.s(4), logo);
    let tx = area.x + logo + ui.s(18);
    let w = area.x + area.w - tx;
    ui.text("Vigil уже работает", RectI::new(tx, start, w, ui.s(34)), ui.f.number, TEXT);
    let desc = "Он сидит в трее возле часов и запускается вместе с Windows";
    ui.text(desc, RectI::new(tx, start + ui.s(34), w, ui.s(24)), ui.f.body, TEXT_MID);

    // One name per program: "Google Chrome — Пароли и Куки" and the like.
    let mut names: Vec<&str> = Vec::new();
    for rule in cfg.protected_apps.iter().filter(|r| r.enabled && r.directory.exists()) {
        let name = rule.name.split([',', '—', '(']).next().unwrap_or(&rule.name).trim();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let found = if names.is_empty() {
        "Знакомых программ не нашлось. Свою можно добавить на вкладке «Защита»".to_string()
    } else {
        names.join(", ")
    };
    let mut y = ui.heading(area, start + ui.s(76), "Что важно знать");
    for (icon, title, desc) in [
        (I_SHIELD, "Под охраной", found.as_str()),
        (
            I_WARNING,
            "Чужая программа будет заморожена",
            "Она останется открытой, но остановится. Вернуть её или закрыть можно в журнале",
        ),
        (
            I_HISTORY,
            "Vigil может ошибиться",
            "Если остановлена знакомая программа, нажмите на неё в журнале правой кнопкой и доверьте ей",
        ),
        (
            I_INFO,
            "Антивирус всё равно нужен",
            "Vigil не ищет вирусы и не видит того, кто уже внедрился внутрь самого браузера",
        ),
    ] {
        let r = RectI::new(area.x, y, area.w, ui.s(60));
        ui.card(r, CARD, LINE);
        ui.centered(icon, RectI::new(r.x + ui.s(10), r.y, ui.s(44), r.h), ui.f.icon, ACCENT);
        let text = RectI::new(r.x + ui.s(44), r.y, r.w, r.h);
        ui.two_lines(text, r.x + r.w - ui.s(16), title, desc);
        y += r.h + ui.s(6);
    }
    y += ui.s(10);
    let right = area.x + area.w;
    let left = ui.button_right(right, y, "Понятно", Style::Accent, UiAction::FinishWelcome);
    ui.button_right(left, y, "Проверить на безопасном примере", Style::Normal, UiAction::SimulateAttack);
    (area, y + ui.s(40) - start)
}

fn overview(ui: &mut Ui, ctx: &Arc<AppContext>, inner: RectI, scroll: i32) -> (RectI, i32) {
    let cfg = ctx.config.read().unwrap().clone();
    let (decoys, protected, changed) = {
        let t = ctx.targets.read().unwrap();
        (t.canary_files.len(), t.protected_groups.len() + t.browser_groups.len(), t.changed_decoys.clone())
    };
    let records = ctx.incidents.lock().map(|g| g.records.clone()).unwrap_or_default();
    let area = scroll_area(ui, inner, 0);
    let start = area.y - scroll;
    let gap = ui.s(10);

    // Current state
    let hero = RectI::new(area.x, start, area.w, ui.s(88));
    ui.card(hero, CARD, LINE);
    let logo = ui.s(52);
    let (lx, ly) = (hero.x + ui.s(18), hero.y + (hero.h - logo) / 2);
    let margin = ui.s(14);
    let place = RectI::new(lx - margin, ly - margin, logo + margin * 2, logo + margin * 2);
    if cfg.protection_enabled {
        // Partly scrolled away it stays still.
        ui.wave_place = Some(place).filter(|p| ui.visible(*p) == *p);
        emblem(ui.c, place, ui.scale, None);
    } else {
        ui.c.draw_logo(lx, ly, logo);
    }
    let by = hero.y + (hero.h - ui.s(32)) / 2;
    let right = hero.x + hero.w - ui.s(18);
    let left = if cfg.protection_enabled {
        ui.button_right(right, by, "Поставить на паузу", Style::Normal, UiAction::ToggleProtection)
    } else {
        ui.button_right(right, by, "Включить защиту", Style::Accent, UiAction::ToggleProtection)
    };
    let (title, desc) = if cfg.protection_enabled {
        let mut parts = vec![
            plural(protected, "программа", "программы", "программ"),
            plural(decoys, "ловушка", "ловушки", "ловушек"),
        ];
        if cfg.anti_clipper_enabled {
            parts.push("буфер обмена".to_string());
        }
        ("Компьютер под защитой", format!("Под охраной: {}", parts.join(", ")))
    } else {
        ("Защита на паузе", "Файлы и буфер обмена сейчас не охраняются".to_string())
    };
    let tx = lx + logo + ui.s(18);
    ui.text(title, RectI::new(tx, hero.y + ui.s(16), left - tx, ui.s(32)), ui.f.number, TEXT);
    ui.text(&desc, RectI::new(tx, hero.y + ui.s(49), left - tx, ui.s(22)), ui.f.body, TEXT_MID);
    let mut y = hero.y + hero.h + gap;

    if let Some(path) = changed.first() {
        let r = RectI::new(area.x, y, area.w, ui.s(60));
        ui.card(r, CARD, LINE);
        ui.centered(I_WARNING, RectI::new(r.x + ui.s(18), r.y, ui.s(52), r.h), ui.f.icon, AMBER);
        let by = r.y + (r.h - ui.s(32)) / 2;
        let left = ui.button_right(right, by, "Это мой файл", Style::Normal, UiAction::ClaimDecoy(path.clone()));
        let left = ui.button_right(left, by, "Вернуть ловушку", Style::Normal, UiAction::RestoreDecoy(path.clone()));
        let title = match changed.len() {
            1 => "Ловушку изменили. Это сделали вы?".to_string(),
            n => format!("Изменены {}. Это сделали вы?", plural(n, "ловушка", "ловушки", "ловушек")),
        };
        let text_r = RectI::new(tx - ui.s(16), r.y, r.w, r.h);
        ui.two_lines(text_r, left, &title, &path.display().to_string());
        y += r.h + gap;
    }

    if !ctx.is_elevated {
        let r = RectI::new(area.x, y, area.w, ui.s(60));
        ui.card(r, CARD, LINE);
        ui.centered(I_WARNING, RectI::new(r.x + ui.s(18), r.y, ui.s(52), r.h), ui.f.icon, AMBER);
        let by = r.y + (r.h - ui.s(32)) / 2;
        let left = ui.button_right(right, by, "Запустить с правами", Style::Normal, UiAction::ElevateAdmin);
        let text_r = RectI::new(tx - ui.s(16), r.y, r.w, r.h);
        ui.two_lines(
            text_r,
            left,
            "Защита неполная",
            "Без прав администратора можно пропустить программу, которая читает файл очень быстро",
        );
        y += r.h + gap;
    }

    // Numbers
    let tile_w = (area.w - gap * 2) / 3;
    for (i, (label, value, target)) in [
        ("Программы под охраной", protected, View::Apps),
        ("Файлы-ловушки", decoys, View::Traps),
        ("Записи в журнале", records.len(), View::Journal),
    ]
    .into_iter()
    .enumerate()
    {
        let r = RectI::new(area.x + i as i32 * (tile_w + gap), y, tile_w, ui.s(76));
        let hov = ui.hover(r);
        ui.card(r, if hov { CARD_HOVER } else { CARD }, LINE);
        let (x, w) = (r.x + ui.s(16), r.w - ui.s(32));
        ui.text(label, RectI::new(x, r.y + ui.s(11), w, ui.s(20)), ui.f.small, TEXT_MID);
        ui.text(&value.to_string(), RectI::new(x, r.y + ui.s(32), w, ui.s(32)), ui.f.number, TEXT);
        ui.hit(r, UiAction::SwitchView(target));
    }
    y += ui.s(76) + ui.s(16);

    // Two columns: reaction and latest records
    let col_w = (area.w - ui.s(20)) / 2;
    let left_col = RectI::new(area.x, y, col_w, 0);
    let right_col = RectI::new(area.x + area.w - col_w, y, col_w, 0);

    let mut ly = ui.heading(left_col, y, "Что делать с нарушителем");
    for (mode, title, desc) in [
        (
            ResponseMode::Terminate,
            "Завершить",
            if cfg.freeze_in_protected_apps {
                "Закрыть программу. В папках программ только заморозить"
            } else {
                "Сразу закрыть программу"
            },
        ),
        (ResponseMode::Suspend, "Заморозить", "Остановить, решение за вами в журнале"),
        (ResponseMode::Alert, "Только сообщить", "Не мешать программе, показать уведомление"),
    ] {
        let r = RectI::new(left_col.x, ly, col_w, ui.s(56));
        let (on, hov) = (cfg.response_mode == mode, ui.hover(r));
        let fill = if on { SELECTED } else if hov { CARD_HOVER } else { CARD };
        ui.card(r, fill, if on { 0x2F6F92 } else { LINE });
        let d = ui.s(18);
        let ring = RectI::new(r.x + ui.s(16), r.y + (r.h - d) / 2, d, d);
        let thick = if on { ui.s(5) } else { ui.line() };
        ui.c.draw_box(ring, d / 2, thick, if on { ON_ACCENT } else { PANEL }, if on { ACCENT } else { TEXT_DIM });
        let text_r = RectI::new(ring.x + ui.s(16), r.y, r.w, r.h);
        ui.two_lines(text_r, r.x + r.w - ui.s(12), title, desc);
        ui.hit(r, UiAction::SetMode(mode));
        ly += r.h + ui.s(6);
    }

    let mut ry = ui.heading(right_col, y, "Последние события");
    let list = RectI::new(right_col.x, ry, col_w, ui.s(180));
    ui.card(list, CARD, LINE);
    if records.is_empty() {
        ui.centered("Пока ничего не случилось", list, ui.f.body, TEXT_DIM);
    }
    for (i, rec) in records.iter().take(3).enumerate() {
        let r = RectI::new(list.x + ui.line(), ry + ui.line(), list.w - ui.line() * 2, ui.s(60) - ui.line());
        if ui.hover(r) {
            let radius = ui.s(7);
            ui.c.fill_round_rect(r, radius, CARD_HOVER);
        }
        if i > 0 {
            let sep = RectI::new(list.x + ui.s(16), ry, list.w - ui.s(32), ui.line());
            ui.c.fill_rect(sep, LINE);
        }
        let right = r.x + r.w - ui.s(16);
        let label = rec.status.label_ru();
        let sw = ui.c.text_width(&label, ui.f.small).min(ui.s(150));
        let sr = RectI::new(right - sw, r.y, sw + ui.s(2), r.h);
        ui.text(&label, sr, ui.f.small, status_color(&rec.status));
        let sub = format!("{}, {}", rec.category_shown(), rec.timestamp);
        ui.two_lines(r, sr.x - ui.s(12), &rec.process_name, &sub);
        ui.hit(r, UiAction::OpenIncident(rec.id));
        ry += ui.s(60);
    }
    (area, ly.max(list.y + list.h) - start)
}

const GUARD_PAGES: [(&str, View); 2] = [("Программы", View::Apps), ("Ловушки и буфер", View::Traps)];
const SETTINGS_PAGES: [(&str, View); 3] = [
    ("Общие", View::General),
    ("Доверенные", View::Trusted),
    ("Проверка", View::Checks),
];

fn apps(ui: &mut Ui, ctx: &Arc<AppContext>, inner: RectI, scroll: i32) -> (RectI, i32) {
    let rules = ctx.config.read().unwrap().protected_apps.clone();
    ui.page_head(inner, "Защита", &GUARD_PAGES, View::Apps);
    let by = inner.y + ui.s(3);
    let left = ui.button_right(inner.x + inner.w, by, "Добавить программу", Style::Accent, UiAction::AddCustomProtectedApp);
    ui.button_right(left, by, "Найти установленные", Style::Normal, UiAction::RescanInstalledApps);

    let area = scroll_area(ui, inner, 52);
    let start = area.y - scroll;
    let mut y = start;
    if rules.is_empty() {
        ui.centered("Список пуст. Добавьте программу или запустите поиск", area, ui.f.body, TEXT_DIM);
    }
    for (idx, rule) in rules.iter().enumerate() {
        let r = RectI::new(area.x, y, area.w, ui.s(80));
        y += r.h + ui.s(6);
        if ui.visible(r).h == 0 {
            continue;
        }
        let exists = rule.directory.exists();
        ui.card(r, CARD, LINE);
        let mid = r.y + r.h / 2;
        let sw_hit = RectI::new(r.x + r.w - ui.s(68), r.y, ui.s(68), r.h);
        let hov = ui.hover(sw_hit);
        let sw = ui.switch(r.x + r.w - ui.s(16), mid, rule.enabled && exists, hov);
        ui.hit(sw_hit, UiAction::ToggleProtectedApp(idx));
        let b = ui.s(32);
        let del = RectI::new(sw.x - ui.s(16) - b, mid - b / 2, b, b);
        ui.icon_button(del, I_DELETE, UiAction::RemoveProtectedApp(idx));
        let left = ui.button_right(
            del.x - ui.s(8),
            mid - b / 2,
            "Разрешить доступ",
            Style::Normal,
            UiAction::AddExtraExeToProtectedApp(idx),
        );

        let x = r.x + ui.s(16);
        let w = left - x - ui.s(8);
        ui.text(&rule.name, RectI::new(x, r.y + ui.s(9), w, ui.s(22)), ui.f.body, TEXT);
        let (dir, color) = if exists {
            (rule.directory.display().to_string(), TEXT_MID)
        } else {
            ("Папка не найдена, охранять нечего".to_string(), AMBER)
        };
        ui.text(&dir, RectI::new(x, r.y + ui.s(31), w, ui.s(19)), ui.f.small, color);
        let access = match rule.allowed_executables.split_first() {
            None => "Доступ не разрешён никому".to_string(),
            Some((first, [])) => format!("Доступ есть у {first}"),
            Some((first, rest)) => format!("Доступ есть у {first} и ещё {}", rest.len()),
        };
        ui.text(&access, RectI::new(x, r.y + ui.s(50), w, ui.s(19)), ui.f.small, TEXT_DIM);
    }
    (area, y - start)
}

fn traps(ui: &mut Ui, ctx: &Arc<AppContext>, inner: RectI, scroll: i32) -> (RectI, i32) {
    let cfg = ctx.config.read().unwrap().clone();
    ui.page_head(inner, "Защита", &GUARD_PAGES, View::Traps);
    let area = scroll_area(ui, inner, 52);
    let start = area.y - scroll;

    let mut y = ui.heading(area, start, "Буфер обмена");
    y = ui.switch_row(
        area,
        y,
        "Следить за подменой адреса кошелька",
        "Если программа заменит скопированный адрес, Vigil вернёт ваш",
        cfg.anti_clipper_enabled,
        UiAction::ToggleAntiClipper,
    );
    let probing = ctx.clipper.is_probe_running();
    y = ui.button_row(
        area,
        y,
        "Проверить, нет ли подмены",
        &ctx.clipper.status_note(),
        if probing { "Идёт проверка" } else { "Проверить" },
        UiAction::ProbeClipperBait,
    );

    y = ui.heading(area, y + ui.s(12), "Файлы-ловушки");
    for (title, desc, on, act) in [
        (
            "Криптокошельки",
            "Поддельные ключи и фразы восстановления",
            cfg.decoy_wallets,
            UiAction::ToggleDecoyWallets,
        ),
        (
            "Пароли и токены",
            "Поддельные логины, секретные ключи и пароли браузера",
            cfg.decoy_credentials,
            UiAction::ToggleDecoyCredentials,
        ),
        (
            "Профиль Telegram",
            "Поддельная папка с сессией Telegram",
            cfg.decoy_telegram,
            UiAction::ToggleDecoyTelegram,
        ),
        (
            "Ловушки среди программ",
            "В папках старых кошельков и браузеров, которые вирусы проверяют",
            cfg.decoys_among_programs,
            UiAction::ToggleProgramDecoys,
        ),
        (
            "Ловушки в личных папках",
            "Скрытые папки в «Документах», «Загрузках» и на рабочем столе",
            cfg.deploy_documents_baits,
            UiAction::ToggleDocumentsBaits,
        ),
    ] {
        y = ui.switch_row(area, y, title, desc, on, act);
    }
    y = ui.button_row(
        area,
        y,
        "Папка с ловушками",
        "Не открывайте сами файлы: защита примет это за атаку",
        "Открыть папку",
        UiAction::OpenDecoysFolder,
    );
    (area, y - start)
}

fn journal(ui: &mut Ui, ctx: &Arc<AppContext>, inner: RectI, scroll: i32) -> (RectI, i32) {
    let records = ctx.incidents.lock().map(|g| g.records.clone()).unwrap_or_default();
    let selected = ctx.selected_incident_id.load(Ordering::Relaxed);
    let active = records.iter().find(|r| r.id == selected).or(records.first());

    ui.page_head(inner, "Журнал", &[], View::Journal);
    if records.is_empty() {
        let hint = RectI::new(inner.x, inner.y + ui.s(52), inner.w, inner.h - ui.s(52));
        ui.centered("Журнал пуст. Здесь появятся программы, которые тронули охраняемые файлы", hint, ui.f.body, TEXT_DIM);
        return (hint, 0);
    }
    ui.button_right(inner.x + inner.w, inner.y + ui.s(3), "Очистить журнал", Style::Normal, UiAction::ClearIncidents);

    let details_h = ui.s(150);
    let list = RectI::new(inner.x, inner.y, inner.w, inner.h - details_h - ui.s(12));
    let area = scroll_area(ui, list, 52);
    let start = area.y - scroll;
    let row_h = ui.s(44);
    let mut y = start;
    for rec in &records {
        let r = RectI::new(area.x, y, area.w, row_h - ui.s(4));
        y += row_h;
        if ui.visible(r).h == 0 {
            continue;
        }
        let on = active.is_some_and(|a| a.id == rec.id);
        let hov = ui.hover(r);
        ui.card(r, if on { SELECTED } else if hov { CARD_HOVER } else { CARD }, if on { 0x2F6F92 } else { LINE });
        let time_w = ui.s(150);
        let name_w = (r.w - time_w) * 30 / 100;
        let status_w = (r.w - time_w) * 28 / 100;
        let cat_w = r.w - time_w - name_w - status_w - ui.s(32);
        let mut x = r.x + ui.s(16);
        for (text, w, font, color) in [
            (rec.process_name.as_str(), name_w, ui.f.body, TEXT),
            (rec.category_shown(), cat_w, ui.f.small, if rec.own_test { ACCENT } else { TEXT_MID }),
            (rec.status.label_ru().as_str(), status_w, ui.f.small, status_color(&rec.status)),
            (rec.timestamp.as_str(), time_w, ui.f.small, TEXT_DIM),
        ] {
            ui.text(text, RectI::new(x, r.y, w - ui.s(12), r.h), font, color);
            x += w;
        }
        ui.hit(r, UiAction::SelectIncident(rec.id));
        let rect = ui.visible(r);
        ui.rows.push(IncidentRowHit { rect, record: rec.clone() });
    }
    ui.set_clip(None);

    if let Some(rec) = active.filter(|_| ui.extra == 0) {
        let r = RectI::new(inner.x, inner.y + inner.h - details_h, inner.w, details_h);
        ui.card(r, CARD, LINE);
        let (x, w) = (r.x + ui.s(16), r.w - ui.s(32));
        let del = RectI::new(r.x + r.w - ui.s(44), r.y + ui.s(8), ui.s(32), ui.s(32));
        ui.icon_button(del, I_DELETE, UiAction::DeleteSingleIncident(rec.id));
        let mut head = format!("{}, PID {}", rec.process_name, rec.pid);
        if rec.own_test {
            head = "Это проверка самого Vigil, а не настоящая угроза".to_string();
        } else if !rec.related.is_empty() {
            let mut names: Vec<&str> = rec.related.iter().map(|p| p.name.as_str()).collect();
            names.dedup();
            head += &format!(" и вместе с ней: {}", names.join(", "));
        }
        ui.text(&head, RectI::new(x, r.y + ui.s(12), w - ui.s(40), ui.s(22)), ui.f.strong, TEXT);
        for (i, (label, value)) in [("Программа", &rec.process_path), (if rec.detector.starts_with("Browser") { "Браузер" } else { "Открыла файл" }, &rec.target_path)]
            .into_iter()
            .enumerate()
        {
            let ty = r.y + ui.s(40) + i as i32 * ui.s(22);
            ui.text(label, RectI::new(x, ty, ui.s(100), ui.s(20)), ui.f.small, TEXT_DIM);
            ui.text(value, RectI::new(x + ui.s(100), ty, w - ui.s(100), ui.s(20)), ui.f.small, TEXT_MID);
        }

        let trust = |relaunch| UiAction::WhitelistIncidentApp {
            rec_id: rec.id,
            exe_path: rec.process_path.clone(),
            relaunch,
        };
        let mut buttons = Vec::new();
        // Our checks use PowerShell. Trusting it would let thieves in who use it as well.
        if !rec.own_test {
            buttons.push(("Что делать?", Style::Normal, UiAction::AdviseOnIncident(rec.id)));
            buttons.push(("Доверять", Style::Normal, trust(false)));
            buttons.push(("Доверять и запустить", Style::Normal, trust(true)));
        }
        buttons.push(("Показать в папке", Style::Normal, UiAction::RevealIncidentFile(rec.process_path.clone())));
        if matches!(rec.status, IncidentStatus::Suspended | IncidentStatus::AlertOnly) {
            buttons.push(("Завершить", Style::Danger, UiAction::KillIncidentPid(rec.id)));
        }
        if !rec.own_test {
            buttons.push(("Сообщить автору", Style::Normal, UiAction::ReportIncident(rec.id)));
        }
        let mut bx = x;
        for (label, style, act) in buttons {
            let bw = ui.button_width(label);
            ui.button(RectI::new(bx, r.y + r.h - ui.s(46), bw, ui.s(32)), label, style, act);
            bx += bw + ui.s(8);
        }
    }
    (area, y - start)
}

fn general(ui: &mut Ui, ctx: &Arc<AppContext>, inner: RectI, scroll: i32) -> (RectI, i32) {
    let cfg = ctx.config.read().unwrap().clone();
    let admin_autostart = is_admin_autostart_enabled();
    ui.page_head(inner, "Настройки", &SETTINGS_PAGES, View::General);
    let area = scroll_area(ui, inner, 52);
    let start = area.y - scroll;
    let installed = is_installed_copy(&ctx.base_dir);
    let mut y = ui.heading(area, start, "Запуск");
    y = ui.switch_row(
        area,
        y,
        "Запускать вместе с Windows",
        "Программа стартует свёрнутой и сразу охраняет",
        admin_autostart || is_autostart_enabled(),
        if installed { UiAction::ToggleAdminAutostart } else { UiAction::ToggleAutostart },
    );
    if !installed {
        y = ui.switch_row(
            area,
            y,
            "Запускать с правами администратора",
            "Полная защита без запроса при каждом входе. Копия ставится в Program Files",
            admin_autostart,
            UiAction::ToggleAdminAutostart,
        );
    }
    for (title, desc, on, act) in [
        (
            "Продолжать работу при закрытии окна",
            "Крестик прячет окно, защита продолжает работать",
            cfg.minimize_to_tray,
            UiAction::ToggleMinimizeToTray,
        ),
        (
            "Значок возле часов",
            "Без него окно открывается ярлыком или из меню «Пуск». Защита работает, уведомления приходят",
            cfg.show_tray_icon,
            UiAction::ToggleTrayIcon,
        ),
    ] {
        y = ui.switch_row(area, y, title, desc, on, act);
    }
    y = ui.button_row(
        area,
        y,
        "Ярлык",
        "Добавить Vigil на рабочий стол",
        "Создать ярлык",
        UiAction::CreateDesktopShortcut,
    );

    y = ui.heading(area, y + ui.s(12), "Реакция");
    y = ui.switch_row(
        area,
        y,
        "Уведомления",
        "Показывать сообщение Windows, когда программа поймана",
        cfg.enable_notifications,
        UiAction::ToggleNotifications,
    );
    y = ui.switch_row(
        area,
        y,
        "Мгновенная заморозка у ловушек",
        "Останавливать программу, пока она ещё открывает ловушку. Нужны права администратора",
        cfg.instant_freeze,
        UiAction::ToggleInstantFreeze,
    );

    y = ui.heading(area, y + ui.s(12), "Язык");
    let (now, other, lang) = match cfg.language {
        Lang::Ru => ("Русский", "English", Lang::En),
        Lang::En => ("English", "Русский", Lang::Ru),
    };
    y = ui.button_row(area, y, "Язык окна и сообщений", now, other, UiAction::SetLanguage(lang));

    if installed {
        y = ui.heading(area, y + ui.s(12), "Обновления");
        y = ui.switch_row(
            area,
            y,
            "Обновлять автоматически",
            "Искать новую версию, когда вы открываете окно, и ставить, когда закрываете. Подделку Vigil не примет",
            cfg.auto_update,
            UiAction::ToggleAutoUpdate,
        );
        let note = ctx.update_note.lock().unwrap().clone();
        y = ui.button_row(area, y, "Обновить сейчас", &note, "Проверить", UiAction::UpdateNow);
    }

    y = ui.heading(area, y + ui.s(12), "Для опытных");
    for (title, desc, on, act) in [
        (
            "В папках программ только замораживать",
            "В режиме «Завершить» ошибку можно будет исправить в журнале",
            cfg.freeze_in_protected_apps,
            UiAction::ToggleFreezeInProtectedApps,
        ),
        (
            "Использовать журнал безопасности Windows",
            "Ловит даже очень быстрое чтение. Работает только с правами администратора",
            cfg.use_kernel_audit_when_elevated,
            UiAction::ToggleKernelAuditSetting,
        ),
    ] {
        y = ui.switch_row(area, y, title, desc, on, act);
    }
    y = ui.heading(area, y + ui.s(12), &format!("Vigil {VERSION}"));
    y = ui.button_row(
        area,
        y,
        "Лицензия и данные",
        "Условия использования и что Vigil знает о вас",
        "Показать",
        UiAction::ShowTerms,
    );
    if installed {
        y = ui.button_row(
            area,
            y,
            "Удалить Vigil",
            "Уберёт программу, ловушки и журнал, вернёт настройки Windows",
            "Удалить",
            UiAction::Uninstall,
        );
    }
    (area, y - start)
}

fn trusted(ui: &mut Ui, ctx: &Arc<AppContext>, inner: RectI, scroll: i32) -> (RectI, i32) {
    let list = ctx.config.read().unwrap().user_exclusions.clone();
    ui.page_head(inner, "Настройки", &SETTINGS_PAGES, View::Trusted);
    ui.button_right(inner.x + inner.w, inner.y + ui.s(3), "Добавить программу", Style::Accent, UiAction::AddWhitelistExe);
    let area = scroll_area(ui, inner, 52);
    let start = area.y - scroll;
    if list.is_empty() {
        ui.centered("Доверенных программ нет. Добавьте программу здесь или в журнале", area, ui.f.body, TEXT_DIM);
        return (area, 0);
    }
    let note = "Этим программам можно открывать любые охраняемые файлы";
    ui.text(note, RectI::new(area.x, start, area.w, ui.s(22)), ui.f.body, TEXT_MID);
    let mut y = start + ui.s(32);
    for (idx, path) in list.iter().enumerate() {
        let r = RectI::new(area.x, y, area.w, ui.s(60));
        ui.card(r, CARD, LINE);
        let b = ui.s(32);
        let del = RectI::new(r.x + r.w - ui.s(14) - b, r.y + (r.h - b) / 2, b, b);
        ui.icon_button(del, I_DELETE, UiAction::RemoveWhitelistIndex(idx));
        let name = path.rsplit('\\').next().unwrap_or(path);
        ui.two_lines(r, del.x - ui.s(12), name, path);
        y += r.h + ui.s(6);
    }
    (area, y - start)
}

fn checks(ui: &mut Ui, inner: RectI, scroll: i32) -> (RectI, i32) {
    ui.page_head(inner, "Настройки", &SETTINGS_PAGES, View::Checks);
    let area = scroll_area(ui, inner, 52);
    let start = area.y - scroll;
    let note = "Безопасные проверки. Обе включают защиту и оставляют запись в журнале";
    ui.text(note, RectI::new(area.x, start, area.w, ui.s(22)), ui.f.body, TEXT_MID);
    let mut y = start + ui.s(32);
    y = ui.button_row(
        area,
        y,
        "Проверить ловушки",
        "Тестовая программа откроет ловушку, Vigil должен её остановить",
        "Запустить",
        UiAction::SimulateAttack,
    );
    y = ui.button_row(
        area,
        y,
        "Проверить защиту буфера",
        "Тестовая программа попробует подменить адрес кошелька. Буфер обмена изменится",
        "Запустить",
        UiAction::SimulateClipperAttack,
    );
    (area, y - start)
}

/// When each picture was begun, how long it took, and whether another one follows at once.
#[cfg(test)]
static FRAMES: Mutex<Vec<(Instant, Duration, bool)>> = Mutex::new(Vec::new());

#[cfg(test)]
pub fn note_frame(begun: Instant, goes_on: bool) {
    FRAMES.lock().unwrap().push((begun, begun.elapsed(), goes_on));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::WatchedTargets;
    use crate::config::{GuardConfig, ProtectedAppRule};

    #[test]
    fn russian_plurals() {
        let f = |n| plural(n, "программа", "программы", "программ");
        assert_eq!(f(1), "1 программа");
        assert_eq!(f(4), "4 программы");
        assert_eq!(f(11), "11 программ");
        assert_eq!(f(22), "22 программы");
        assert_eq!(f(0), "0 программ");
    }

    /// Made-up data in `%VIGIL_PREVIEW_DIR%`, so the real settings and journal stay untouched.
    fn preview_context() -> (PathBuf, Arc<AppContext>) {
        let dir = PathBuf::from(std::env::var("VIGIL_PREVIEW_DIR").unwrap());
        let mut cfg = GuardConfig::bare_for_tests();
        if std::env::var("VIGIL_PREVIEW_ENGLISH").is_ok() {
            cfg.language = Lang::En;
            cfg.language.use_it();
        }
        for (name, folder, exes) in [
            ("Telegram Desktop", r"C:\Windows", vec!["telegram.exe", "updater.exe", "ayugram.exe"]),
            ("Discord", r"C:\Windows\System32", vec!["discord.exe"]),
            ("FileZilla, пароли серверов", r"C:\Windows\Fonts", vec!["filezilla.exe"]),
            ("Steam", r"C:\No such folder", vec!["steam.exe"]),
            ("Google Chrome, куки и сессии", r"C:\Windows\Web", vec!["chrome.exe"]),
            ("OpenSSH, приватные ключи", r"C:\Windows\Logs", vec![]),
        ] {
            cfg.protected_apps.push(ProtectedAppRule {
                name: name.into(),
                category: "Приложения".into(),
                enabled: true,
                is_custom: false,
                directory: folder.into(),
                allowed_executables: exes.into_iter().map(String::from).collect(),
            });
        }
        cfg.response_mode = crate::config::ResponseMode::Suspend;
        cfg.user_exclusions = vec![r"C:\Tools\rustyfiles\rustyfiles.exe".into()];
        let targets = WatchedTargets {
            canary_files: vec![PathBuf::new(); 10],
            protected_groups: vec![Default::default(); 4],
            changed_decoys: if std::env::var("VIGIL_PREVIEW_CHANGED").is_ok() {
                vec![r"C:\Users\Example\Desktop\Crypto 2023\my passwords.txt".into(); 2]
            } else {
                Vec::new()
            },
            ..Default::default()
        };
        let mut ctx = AppContext::new(dir.clone(), dir.join("config.toml"), cfg, targets);
        let ctx_mut = Arc::get_mut(&mut ctx).unwrap();
        ctx_mut.is_elevated = std::env::var("VIGIL_PREVIEW_ADMIN").is_ok();
        let cfg_english = std::env::var("VIGIL_PREVIEW_ENGLISH").is_ok();
        // Also shown in the README, so the programs are made up.
        let home = r"C:\Users\Example";
        for (i, (exe, target, category, status)) in [
            (r"\Downloads\free_skins.exe", r"\Desktop\Old wallets\wallet seed.txt", "Ловушка: криптокошелёк", IncidentStatus::Suspended),
            (r"\AppData\Local\Temp\setup_crack.exe", r"\AppData\Local\Google\Chrome\User Data\Default\Login Data", "Защита сессий браузера", IncidentStatus::Suspended),
            (r"\AppData\Local\Example Backup\backup.exe", r"\AppData\Roaming\FileZilla\sitemanager.xml", "Защита программы", IncidentStatus::UnfrozenTrusted),
            (r"\AppData\Roaming\update_service.exe", r"\AppData\Roaming\Telegram Desktop\tdata\key_datas", "Защита сессии Telegram", IncidentStatus::Terminated),
            (r"\Downloads\test.exe", r"\Documents\Private\passwords.txt", "Ловушка: пароли и токены", IncidentStatus::Suspended),
            (r"\Downloads\cleaner.exe", r"\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb", "Защита токена Discord", IncidentStatus::AlertOnly),
            (r"\Downloads\miner.exe", r"\AppData\Roaming\Exodus\exodus.wallet\seed.seco", "Защита криптокошелька", IncidentStatus::ActionFailed(if cfg_english { "access denied" } else { "нет доступа" }.into())),
        ]
        .into_iter()
        .cycle()
        .take(14)
        .enumerate()
        {
            ctx.incidents.lock().unwrap().records.push(IncidentRecord {
                id: i as u64 + 1,
                timestamp: format!("2026-12-27 {}:{:02}:11", 21 - i, 47 - 3 * i),
                pid: 4120 + 36 * i as u32,
                process_name: exe.rsplit('\\').next().unwrap().into(),
                process_path: format!("{home}{exe}"),
                target_path: format!("{home}{target}"),
                category: category.into(),
                detector: "InstantFreeze".into(),
                process_started: 0,
                related: Vec::new(),
                own_test: i % 7 == 4,
                status,
            });
        }
        // The steps of the moving picture in the README: nothing yet, frozen, closed by the user.
        if let Ok(step) = std::env::var("VIGIL_PREVIEW_STORY") {
            let mut store = ctx.incidents.lock().unwrap();
            store.records.retain(|rec| [1, 3, 5, 6].contains(&rec.id) && (step != "0" || rec.id != 1));
            if step == "2" {
                store.records[0].status = IncidentStatus::Terminated;
            }
        }
        ctx.selected_incident_id.store(1, Ordering::Relaxed);
        (dir, ctx)
    }

    /// Opens the real window. Only switch pages in it: other actions change this user's settings.
    #[test]
    #[ignore = "opens a window; close it with WM_CLOSE, wparam 999"]
    fn preview_window() {
        create_and_run_gui(preview_context().1, false).unwrap();
        let frames = FRAMES.lock().unwrap();
        for two in frames.windows(2).filter(|two| two[0].2) {
            println!("frame {:.2} {:.2}", (two[1].0 - two[0].0).as_secs_f64() * 1e3, two[1].1.as_secs_f64() * 1e3);
        }
    }

    /// Draws every page into `%VIGIL_PREVIEW_DIR%\*.bmp`, without a window.
    #[test]
    #[ignore = "writes pictures; run by hand to look at the design"]
    fn preview_pages() {
        let (dir, ctx) = preview_context();
        let _ = GUI_CTX.set(ctx);
        let _ = GUI_STATE.set(Mutex::new(GuiRuntimeState::new()));

        for (scale, w, h) in [(1.0, 1060, 700), (1.0, 960, 640), (1.5, 1590, 1050)] {
            let fonts = FontBank::create(scale);
            let mut canvas = unsafe { OffscreenCanvas::new(std::ptr::null_mut(), w, h).unwrap() };
            for (name, view, scroll) in [
                ("welcome", View::Welcome, 0),
                ("overview", View::Overview, 0),
                ("overview-wave", View::Overview, 0),
                ("general-moving", View::General, 0),
                ("general-switch", View::General, 0),
                ("apps", View::Apps, 0),
                ("traps", View::Traps, 0),
                ("traps-end", View::Traps, 10_000),
                ("journal", View::Journal, 0),
                ("general", View::General, 0),
                ("general-end", View::General, 10_000),
                ("trusted", View::Trusted, 0),
                ("checks", View::Checks, 0),
            ] {
                {
                    let mut st = GUI_STATE.get().unwrap().lock().unwrap();
                    st.view = view;
                    st.scroll = scroll;
                    st.motion = Motion::default();
                    st.flash = (view == View::Checks)
                        .then(|| ("Проверка запущена, результат появится в журнале".into(), Instant::now()));
                }
                // The first pass finds the scroll limit, the second one uses it.
                render_window(false, &mut canvas, &fonts, scale);
                render_window(false, &mut canvas, &fonts, scale);
                let (mut fade, mut strip) = (None, None);
                let state = || GUI_STATE.get().unwrap().lock().unwrap();
                let mut next = |canvas: &mut OffscreenCanvas| next_picture(false, canvas, &mut fade, &mut strip, &fonts, scale);
                match name {
                    "overview-wave" => {
                        let start = Instant::now();
                        state().motion.wave_since = start.checked_sub(Duration::from_millis(300));
                        STALE.store(false, Ordering::Relaxed);
                        for _ in 0..50 {
                            assert_eq!(next(&mut canvas), state().motion.wave_place);
                        }
                        let wave = start.elapsed() / 50;
                        let start = Instant::now();
                        for _ in 0..50 {
                            render_window(false, &mut canvas, &fonts, scale);
                        }
                        println!("scale {scale}: wave {wave:?}, whole window {:?}", start.elapsed() / 50);
                        next(&mut canvas);
                    }
                    "general-moving" => {
                        state().view = View::Overview;
                        render_window(false, &mut canvas, &fonts, scale);
                        state().open(View::General);
                        STALE.store(true, Ordering::Relaxed);
                        let start = Instant::now();
                        assert!(next(&mut canvas).is_some());
                        let first = start.elapsed();
                        let start = Instant::now();
                        // Without optimisation this may take longer than the whole movement.
                        for _ in 0..5 {
                            next(&mut canvas);
                        }
                        println!("scale {scale}: page starts in {first:?}, then {:?} each", start.elapsed() / 5);
                    }
                    "general-switch" => {
                        // As if all of them had just been switched over.
                        state().motion.switches.iter_mut().for_each(|shot| shot.on = !shot.on);
                        canvas.fill_rect(RectI::new(0, 0, 1, 1), 0);
                        STALE.store(true, Ordering::Relaxed);
                        assert!(next(&mut canvas).is_some());
                        assert!(state().motion.sliding.len() >= 4);
                        std::thread::sleep(Duration::from_millis(8));
                        next(&mut canvas);
                    }
                    _ => {}
                }
                let pixels = canvas.snapshot();
                let mut bmp = Vec::with_capacity(54 + pixels.len() * 4);
                bmp.extend(b"BM");
                for v in [54 + pixels.len() as u32 * 4, 0, 54, 40, w as u32, (-h) as u32, 1 | (32 << 16)] {
                    bmp.extend(v.to_le_bytes());
                }
                bmp.extend([0u8; 24]);
                bmp.extend(pixels.iter().flat_map(|p| p.to_le_bytes()));
                std::fs::write(dir.join(format!("{name}-{w}.bmp")), bmp).unwrap();
            }
        }
    }

    #[test]
    fn movements_start_fast_and_arrive() {
        assert_eq!((ease(0.0).round(), ease(1.0), ease(7.0)), (0.0, 1.0, 1.0));
        assert!(ease(0.1) > 0.3 && ease(0.5) > 0.9);
        assert!((0..100).all(|i| ease(i as f32 / 100.0) <= ease((i + 1) as f32 / 100.0) + 1e-3));
    }

    #[test]
    fn a_fade_goes_from_one_picture_to_the_other() {
        let mut canvas = unsafe { OffscreenCanvas::new(std::ptr::null_mut(), 60, 20).unwrap() };
        canvas.fill_rect(RectI::new(0, 0, 60, 20), PANEL);
        let from = canvas.snapshot();
        assert!(Fade::new(from.clone(), from.clone(), 60).is_none());
        canvas.fill_rect(RectI::new(20, 5, 7, 3), TEXT);
        let to = canvas.snapshot();
        let mut fade = Fade::new(from.clone(), to.clone(), 60).unwrap();
        assert_eq!(fade.rect, RectI::new(20, 5, 7, 3));
        // From both sides, also when nothing of the page fits.
        for distance in [14.0, -14.0, 17.5, -17.5, 0.0, 90.0, -90.0] {
            fade.slide = Some((RectI::new(4, 2, 50, 16), distance));
            fade.rect = RectI::new(0, 0, 60, 20);
            for (t, picture) in [(0.0, &from), (1.0, &to)] {
                canvas.draw_fade(&fade, t);
                assert!(canvas.snapshot() == *picture, "{distance} {t}");
            }
            (1..40).for_each(|i| canvas.draw_fade(&fade, i as f32 / 40.0));
        }

    }

    #[test]
    fn the_scroll_bar_follows_the_mouse() {
        let mut st = GuiRuntimeState::new();
        (st.motion.area, st.motion.content_h, st.max_scroll) = (RectI::new(20, 100, 800, 400), 1000, 600);
        let handle = thumb(&st.motion, 0.0, 1.0);
        assert_eq!((handle.y, handle.h), (100, 160));
        (st.mouse_x, st.mouse_y) = (828, 130);
        assert!(st.at_scroll_bar(1.0));
        let held = st.mouse_y - handle.y;
        assert_eq!(st.dragged_to(held, 1.0), 0.0);
        for y in [150, 200, 270, 370] {
            st.mouse_y = y;
            let to = st.dragged_to(held, 1.0);
            assert_eq!(thumb(&st.motion, to, 1.0).y, y - held);
        }
        assert_eq!(st.dragged_to(held, 1.0), 600.0);
        st.mouse_y = 5000;
        let beyond = st.dragged_to(held, 1.0);
        st.scroll_to(beyond);
        assert_eq!(st.scroll_goal(), 600.0);
        st.max_scroll = 0;
        assert!(!st.at_scroll_bar(1.0));
    }

    #[test]
    fn a_page_glides_without_jumps() {
        let mut glide = Glide { position: 0.0, speed: 0.0, target: 300.0, at: Instant::now() };
        let (mut before, mut step) = (0.0, 0.0f32);
        for i in 0..200 {
            if i == 10 {
                glide.target = 600.0;
            }
            glide.step(1.0 / 144.0);
            let now = glide.position - before;
            assert!(now >= 0.0 && (now - step).abs() < 25.0, "{i}: {step} then {now}");
            (before, step) = (glide.position, now);
        }
        assert_eq!((glide.position, glide.speed), (600.0, 0.0));

        // Line 1 of the strip is line 11 of the page.
        let pixels = (0..12u32).flat_map(|y| [0xFF00_0000 | y * 16; 5]).collect();
        let strip = Strip { pixels, area: RectI::new(2, 1, 5, 6), from: 10, rows: 12 };
        let mut canvas = unsafe { OffscreenCanvas::new(std::ptr::null_mut(), 9, 9).unwrap() };
        for (position, first) in [(10.0, 0), (13.0, 48), (13.5, 56), (16.0, 96), (99.0, 96), (0.0, 0)] {
            canvas.draw_strip(&strip, position);
            assert_eq!(canvas.pixel(2, 1), first, "{position}");
            assert_eq!(canvas.pixel(6, 6), first + 80);
        }
    }
}
