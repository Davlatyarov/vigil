//! Everything the main window draws: title bar, tabs, pages and the status bar.
//! Pages only read state and register clickable areas; the actions live in `gui.rs`.

use super::*;
use crate::canvas::{FontBank, OffscreenCanvas, TextAlign};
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
}

impl Ui<'_> {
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

    fn icon_button(&mut self, r: RectI, glyph: &str, action: UiAction) {
        let hov = self.hover(r);
        if hov {
            let radius = self.s(5);
            self.c.fill_round_rect(r, radius, CONTROL_HOVER);
        }
        self.centered(glyph, r, self.f.icon, if hov { TEXT } else { TEXT_MID });
        self.hit(r, action);
    }

    fn switch(&mut self, right: i32, mid_y: i32, on: bool, hov: bool) -> RectI {
        let (w, h) = (self.s(40), self.s(20));
        let r = RectI::new(right - w, mid_y - h / 2, w, h);
        let knob = self.s(if hov { 14 } else { 12 });
        let pad = (h - knob) / 2;
        let line = self.line();
        if on {
            self.c.fill_round_rect(r, h / 2, if hov { ACCENT_HOVER } else { ACCENT });
        } else {
            self.c.draw_box(r, h / 2, line, if hov { CARD_HOVER } else { PANEL }, TEXT_DIM);
        }
        let x = if on { r.x + w - pad - knob } else { r.x + pad };
        let knob_r = RectI::new(x, r.y + pad, knob, knob);
        self.c.fill_round_rect(knob_r, knob / 2, if on { ON_ACCENT } else { TEXT_MID });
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

pub fn render_window(maximized: bool, canvas: &mut OffscreenCanvas, fonts: &FontBank, scale: f32) {
    let (Some(ctx), Some(st_lock)) = (GUI_CTX.get(), GUI_STATE.get()) else {
        return;
    };
    let (view, mouse, scroll, flash) = {
        let Ok(st) = st_lock.lock() else {
            return;
        };
        let flash = st.flash.as_ref().map(|(text, _)| text.clone());
        (st.view, (st.mouse_x, st.mouse_y), st.scroll, flash)
    };
    let (w, h) = (canvas.width, canvas.height);
    let mut ui = Ui {
        c: canvas,
        f: fonts,
        scale,
        mouse,
        clip: None,
        hits: Vec::with_capacity(64),
        rows: Vec::new(),
    };
    ui.set_clip(None);
    ui.c.fill_rect(RectI::new(0, 0, w, h), BG);

    title_bar(&mut ui, w, maximized);
    tabs(&mut ui, view);

    let m = ui.s(12);
    let top = ui.s(88);
    let panel = RectI::new(m, top, w - m * 2, h - top - ui.s(44));
    ui.card(panel, PANEL, LINE);
    let pad = ui.s(20);
    let inner = RectI::new(panel.x + pad, panel.y + ui.s(16), panel.w - pad * 2, panel.h - ui.s(28));

    let (area, content_h) = match view {
        View::Welcome => welcome(&mut ui, ctx, inner, scroll),
        View::Overview => overview(&mut ui, ctx, inner, scroll),
        View::Apps => apps(&mut ui, ctx, inner, scroll),
        View::Traps => traps(&mut ui, ctx, inner, scroll),
        View::Journal => journal(&mut ui, ctx, inner, scroll),
        View::General => general(&mut ui, ctx, inner, scroll),
        View::Trusted => trusted(&mut ui, ctx, inner, scroll),
        View::Checks => checks(&mut ui, inner, scroll),
    };
    ui.set_clip(None);

    let max_scroll = (content_h - area.h).max(0);
    if max_scroll > 0 {
        let bar_h = (area.h * area.h / content_h).max(ui.s(28));
        let y = area.y + (area.h - bar_h) * scroll.min(max_scroll) / max_scroll;
        let bar = RectI::new(area.x + area.w + ui.s(7), y, ui.s(4), bar_h);
        let radius = ui.s(2);
        ui.c.fill_round_rect(bar, radius, 0x5A5A5A);
    }

    status_bar(&mut ui, ctx, w, h);
    if let Some(msg) = flash {
        toast(&mut ui, panel, &msg);
    }

    let (hits, rows) = (ui.hits, ui.rows);
    if let Ok(mut st) = st_lock.lock() {
        st.hit_regions = hits;
        st.incident_rows = rows;
        st.max_scroll = max_scroll;
        st.scroll = st.scroll.min(max_scroll);
    }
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
        ui.centered(glyph, r, ui.f.icon_small, TEXT);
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
        ui.centered(icon, RectI::new(r.x + ui.s(8), r.y, ui.s(24), r.h), ui.f.icon, color);
        ui.text(label, RectI::new(r.x + ui.s(38), r.y, tw + ui.s(4), r.h), ui.f.body, color);
        if active {
            let bar = RectI::new(r.x + ui.s(10), r.y + r.h - ui.s(1), r.w - ui.s(20), ui.s(3));
            ui.c.fill_round_rect(bar, bar.h / 2, ACCENT);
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
    let area = RectI::new(inner.x, inner.y + head, inner.w, inner.h - head);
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
    let (decoys, protected) = {
        let t = ctx.targets.read().unwrap();
        (t.canary_files.len(), t.protected_groups.len() + t.browser_groups.len())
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
    ui.c.draw_logo(lx, ly, logo);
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
        let sub = format!("{}, {}", rec.category, rec.timestamp);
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
            "Ловушка в «Документах»",
            "Папка Wallet_Backups_Vault, исчезает при выключении",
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
            (rec.category.as_str(), cat_w, ui.f.small, TEXT_MID),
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

    if let Some(rec) = active {
        let r = RectI::new(inner.x, inner.y + inner.h - details_h, inner.w, details_h);
        ui.card(r, CARD, LINE);
        let (x, w) = (r.x + ui.s(16), r.w - ui.s(32));
        let del = RectI::new(r.x + r.w - ui.s(44), r.y + ui.s(8), ui.s(32), ui.s(32));
        ui.icon_button(del, I_DELETE, UiAction::DeleteSingleIncident(rec.id));
        let head = format!("{}, PID {}", rec.process_name, rec.pid);
        ui.text(&head, RectI::new(x, r.y + ui.s(12), w - ui.s(40), ui.s(22)), ui.f.strong, TEXT);
        for (i, (label, value)) in [("Программа", &rec.process_path), ("Открыла файл", &rec.target_path)]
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
        let mut buttons = vec![
            ("Доверять", Style::Normal, trust(false)),
            ("Доверять и запустить", Style::Normal, trust(true)),
            ("Показать в папке", Style::Normal, UiAction::RevealIncidentFile(rec.process_path.clone())),
        ];
        if matches!(rec.status, IncidentStatus::Suspended | IncidentStatus::AlertOnly) {
            buttons.push(("Завершить", Style::Danger, UiAction::KillIncidentPid(rec.id)));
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
        "Программа стартует свёрнутой, значок появится возле часов",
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
            "Оставлять в трее при закрытии окна",
            "Крестик прячет окно, защита продолжает работать",
            cfg.minimize_to_tray,
            UiAction::ToggleMinimizeToTray,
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
    if installed {
        y = ui.heading(area, y + ui.s(12), &format!("Vigil {VERSION}"));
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
        cfg.user_exclusions = vec![r"C:\Tools\rustyfiles\rustyfiles.exe".into()];
        let targets = WatchedTargets {
            canary_files: vec![PathBuf::new(); 10],
            protected_groups: vec![Default::default(); 4],
            ..Default::default()
        };
        let mut ctx = AppContext::new(dir.clone(), dir.join("config.toml"), cfg, targets);
        let ctx_mut = Arc::get_mut(&mut ctx).unwrap();
        ctx_mut.is_elevated = std::env::var("VIGIL_PREVIEW_ADMIN").is_ok();
        for (i, status) in [
            IncidentStatus::Terminated,
            IncidentStatus::Suspended,
            IncidentStatus::AlertOnly,
            IncidentStatus::UnfrozenTrusted,
            IncidentStatus::ActionFailed("нет доступа".into()),
        ]
        .into_iter()
        .cycle()
        .take(14)
        .enumerate()
        {
            ctx.incidents.lock().unwrap().records.push(IncidentRecord {
                id: i as u64 + 1,
                timestamp: "2026-12-27 21:03:11".into(),
                pid: 4120 + i as u32,
                process_name: ["powershell.exe", "nvcontainer.exe", "updater_service.exe"][i % 3].into(),
                process_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
                target_path: r"C:\Users\Example\AppData\Roaming\FileZilla\sitemanager.xml".into(),
                category: "Защита сессии Telegram".into(),
                detector: "Restart Manager".into(),
                process_started: 0,
                status,
            });
        }
        ctx.selected_incident_id.store(2, Ordering::Relaxed);
        (dir, ctx)
    }

    /// Opens the real window. Only switch pages in it: other actions change this user's settings.
    #[test]
    #[ignore = "opens a window; close it with WM_CLOSE, wparam 999"]
    fn preview_window() {
        create_and_run_gui(preview_context().1, false).unwrap();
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
                ("apps", View::Apps, 0),
                ("traps", View::Traps, 0),
                ("traps-end", View::Traps, 10_000),
                ("journal", View::Journal, 0),
                ("general", View::General, 0),
                ("trusted", View::Trusted, 0),
                ("checks", View::Checks, 0),
            ] {
                {
                    let mut st = GUI_STATE.get().unwrap().lock().unwrap();
                    st.view = view;
                    st.scroll = scroll;
                    st.flash = (view == View::Checks)
                        .then(|| ("Проверка запущена, результат появится в журнале".into(), Instant::now()));
                }
                // The first pass finds the scroll limit, the second one uses it.
                render_window(false, &mut canvas, &fonts, scale);
                render_window(false, &mut canvas, &fonts, scale);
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
}
