use std::f32::consts::FRAC_PI_2;
use std::path::PathBuf;

use egui::{
    Align, Align2, Color32, FontData, FontDefinitions, FontFamily, FontId, Frame, Id, Layout,
    Margin, Mesh, Pos2, Rect, ResizeDirection, Rounding, Sense, Shape, Stroke, Ui, Vec2,
    ViewportCommand,
};
use honeycrypt_core::{calculate_strength, StrengthLevel};

type GlassRounding = Rounding;

/// Converts straight 8-bit RGBA into premultiplied `Color32` at compile time.
pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Color32 {
    let pr = ((r as u16 * a as u16 + 127) / 255) as u8;
    let pg = ((g as u16 * a as u16 + 127) / 255) as u8;
    let pb = ((b as u16 * a as u16 + 127) / 255) as u8;
    Color32::from_rgba_premultiplied(pr, pg, pb, a)
}

// ---------------------------------------------------------------------------
// 8px Grid Spacing, Typography & Radius Tokens
// ---------------------------------------------------------------------------
pub const SPACE_1: f32 = 8.0;
pub const SPACE_2: f32 = 16.0;
pub const SPACE_3: f32 = 24.0;

pub const RADIUS_SM: f32 = 8.0;
pub const RADIUS_MD: f32 = 12.0;
pub const RADIUS_LG: f32 = 16.0;

pub const CONTROL_HEIGHT: f32 = 40.0;
pub const TITLEBAR_HEIGHT: f32 = 42.0;

pub const FONT_SIZE_TITLE: f32 = 16.0;
pub const FONT_SIZE_SECTION: f32 = 14.5;
pub const FONT_SIZE_BODY: f32 = 13.0;
pub const FONT_SIZE_HINT: f32 = 11.5;

// ---------------------------------------------------------------------------
// Centralized Color System (Dark Glass + Single Honey-Amber Accent)
// ---------------------------------------------------------------------------
pub const WINDOW_BACKDROP_TINT: Color32 = rgba(12, 14, 20, 174);
pub const WINDOW_BACKDROP_FALLBACK: Color32 = rgba(13, 15, 22, 240);
pub const WINDOW_OUTER_BORDER: Color32 = rgba(255, 255, 255, 32);

pub const SURFACE_CARD: Color32 = rgba(255, 255, 255, 25); // ~10% white glass fill
pub const SURFACE_SUBCARD: Color32 = rgba(255, 255, 255, 16); // subtle nested card
pub const SURFACE_INPUT: Color32 = rgba(0, 0, 0, 108); // darker translucent well
pub const SURFACE_TAB_RAIL: Color32 = rgba(0, 0, 0, 88);
pub const SURFACE_MODAL_SCRIM: Color32 = rgba(4, 6, 12, 185);
pub const SURFACE_MODAL: Color32 = rgba(20, 23, 32, 242);

pub const BORDER_GLASS: Color32 = rgba(255, 255, 255, 36); // ~14% white hairline
pub const BORDER_SPECULAR: Color32 = rgba(255, 255, 255, 52);
pub const BORDER_DASHED: Color32 = rgba(255, 255, 255, 42);
pub const SHADOW_SOFT: Color32 = rgba(0, 0, 0, 56);

// Single Honey-Amber Accent
pub const ACCENT: Color32 = Color32::from_rgb(245, 166, 35);
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(255, 186, 68);
pub const ACCENT_PRESSED: Color32 = Color32::from_rgb(218, 142, 20);
pub const ACCENT_TINT: Color32 = rgba(245, 166, 35, 32);
pub const ACCENT_FOCUS_GLOW: Color32 = rgba(245, 166, 35, 90);
pub const TEXT_ON_ACCENT: Color32 = Color32::from_rgb(18, 14, 8);

// Glass Button States
pub const BTN_GLASS_IDLE: Color32 = rgba(255, 255, 255, 22);
pub const BTN_GLASS_HOVER: Color32 = rgba(255, 255, 255, 38);
pub const BTN_GLASS_PRESSED: Color32 = rgba(255, 255, 255, 16);
pub const BTN_GHOST_HOVER: Color32 = rgba(255, 255, 255, 20);
pub const BTN_DISABLED: Color32 = rgba(255, 255, 255, 10);

// Typography
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(242, 244, 248);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(168, 174, 190);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(112, 118, 134);

// Semantic Status Tokens (Strength, Self-Destruct Warning, Modals)
pub const SEMANTIC_SUCCESS: Color32 = Color32::from_rgb(52, 211, 153);
pub const SEMANTIC_DANGER: Color32 = Color32::from_rgb(224, 72, 86);
pub const SEMANTIC_DANGER_HOVER: Color32 = Color32::from_rgb(242, 92, 105);
pub const SEMANTIC_DANGER_SOFT: Color32 = Color32::from_rgb(255, 146, 152);
pub const SEMANTIC_WARNING: Color32 = ACCENT;

const ANIM_SECS: f32 = 0.135;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BackdropKind {
    Mica,
    Acrylic,
    Fallback,
}

impl BackdropKind {
    pub fn is_native_translucent(self) -> bool {
        !matches!(self, Self::Fallback)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Mica => "Win11 Mica",
            Self::Acrylic => "Acrylic",
            Self::Fallback => "Translucent Dark",
        }
    }
}

/// Configures native Windows 11 Mica -> Acrylic -> Semi-transparent fallback + rounded corners.
#[cfg(target_os = "windows")]
pub fn apply_window_backdrop<T: raw_window_handle::HasWindowHandle>(
    handle_owner: &T,
) -> BackdropKind {
    use core::ffi::c_void;
    use raw_window_handle::RawWindowHandle;

    #[repr(C)]
    struct Margins {
        cx_left_width: i32,
        cx_right_width: i32,
        cy_top_height: i32,
        cy_bottom_height: i32,
    }

    #[repr(C)]
    struct AccentPolicy {
        accent_state: u32,
        accent_flags: u32,
        gradient_color: u32,
        animation_id: u32,
    }

    #[repr(C)]
    struct WindowCompositionAttribData {
        attrib: u32,
        pv_data: *mut c_void,
        cb_data: usize,
    }

    #[repr(C)]
    struct WtaOptions {
        dw_flags: u32,
        dw_mask: u32,
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
        fn DwmExtendFrameIntoClientArea(hwnd: isize, p_mar_inset: *const Margins) -> i32;
    }

    #[link(name = "uxtheme")]
    extern "system" {
        fn SetWindowThemeAttribute(
            hwnd: isize,
            e_attribute: i32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, n_index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, n_index: i32, dw_new_long: isize) -> isize;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleA(lp_module_name: *const u8) -> isize;
        fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    }

    let Ok(wh) = handle_owner.window_handle() else {
        return BackdropKind::Fallback;
    };
    let RawWindowHandle::Win32(win32) = wh.as_raw() else {
        return BackdropKind::Fallback;
    };
    let hwnd = win32.hwnd.get();

    unsafe {
        // Suppress native Windows DWM caption buttons/text/icon so only our custom title bar draws
        let wta = WtaOptions {
            dw_flags: 0x0F, // WTNCA_NODRAWCAPTION | NODRAWICON | NOSYSMENU | NOMIRRORHELP
            dw_mask: 0x0F,
        };
        let _ = SetWindowThemeAttribute(
            hwnd,
            1, // WTA_NONCLIENT
            &wta as *const WtaOptions as *const c_void,
            std::mem::size_of::<WtaOptions>() as u32,
        );

        const GWL_STYLE: i32 = -16;
        const WS_CAPTION: isize = 0x00C0_0000;
        const WS_SYSMENU: isize = 0x0008_0000;
        const SWP_NOSIZE: u32 = 0x0001;
        const SWP_NOMOVE: u32 = 0x0002;
        const SWP_NOZORDER: u32 = 0x0004;
        const SWP_NOACTIVATE: u32 = 0x0010;
        const SWP_FRAMECHANGED: u32 = 0x0020;

        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        if (style & (WS_CAPTION | WS_SYSMENU)) != 0 {
            SetWindowLongPtrW(hwnd, GWL_STYLE, style & !(WS_CAPTION | WS_SYSMENU));
            SetWindowPos(
                hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
        // Dark title/chrome hint
        let dark: i32 = 1;
        let _ = DwmSetWindowAttribute(
            hwnd,
            20, // DWMWA_USE_IMMERSIVE_DARK_MODE
            &dark as *const i32 as *const c_void,
            std::mem::size_of::<i32>() as u32,
        );

        // Windows 11 rounded corners (DWMWCP_ROUND = 2)
        let corner: i32 = 2;
        let _ = DwmSetWindowAttribute(
            hwnd,
            33, // DWMWA_WINDOW_CORNER_PREFERENCE
            &corner as *const i32 as *const c_void,
            std::mem::size_of::<i32>() as u32,
        );

        // Extend glass frame into full client area so alpha pixels reveal Mica/Acrylic
        let margins = Margins {
            cx_left_width: -1,
            cx_right_width: -1,
            cy_top_height: -1,
            cy_bottom_height: -1,
        };
        let ext_hr = DwmExtendFrameIntoClientArea(hwnd, &margins);

        if ext_hr == 0 {
            // 1. Try Windows 11 Mica first (DWMSBT_MAINWINDOW = 2) — silky-smooth drag/resize
            let mica: i32 = 2;
            if DwmSetWindowAttribute(
                hwnd,
                38, // DWMWA_SYSTEMBACKDROP_TYPE
                &mica as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as u32,
            ) == 0
            {
                return BackdropKind::Mica;
            }

            // 2. Fallback to Windows 11 Acrylic (DWMSBT_TRANSIENTWINDOW = 3)
            let acrylic: i32 = 3;
            if DwmSetWindowAttribute(
                hwnd,
                38,
                &acrylic as *const i32 as *const c_void,
                std::mem::size_of::<i32>() as u32,
            ) == 0
            {
                return BackdropKind::Acrylic;
            }
        }

        // 3. Windows 10 SetWindowCompositionAttribute Acrylic fallback
        let user32 = GetModuleHandleA(b"user32.dll\0".as_ptr());
        if user32 != 0 {
            let proc = GetProcAddress(user32, b"SetWindowCompositionAttribute\0".as_ptr());
            if !proc.is_null() {
                type SetWcaFn = unsafe extern "system" fn(isize, *mut WindowCompositionAttribData) -> i32;
                let set_wca: SetWcaFn = std::mem::transmute(proc);
                let mut policy = AccentPolicy {
                    accent_state: 4, // ACCENT_ENABLE_ACRYLICBLURBEHIND
                    accent_flags: 2,
                    gradient_color: 0x99_14_10_0C,
                    animation_id: 0,
                };
                let mut data = WindowCompositionAttribData {
                    attrib: 19, // WCA_ACCENT_POLICY
                    pv_data: &mut policy as *mut AccentPolicy as *mut c_void,
                    cb_data: std::mem::size_of::<AccentPolicy>(),
                };
                if set_wca(hwnd, &mut data) != 0 {
                    return BackdropKind::Acrylic;
                }
            }
        }
    }

    BackdropKind::Fallback
}

#[cfg(not(target_os = "windows"))]
pub fn apply_window_backdrop<T>(_handle_owner: &T) -> BackdropKind {
    BackdropKind::Fallback
}

/// Ensures `winit` does not restore `WS_CAPTION` / `WS_SYSMENU` (e.g. after maximize/restore).
#[cfg(target_os = "windows")]
pub fn ensure_no_native_caption<T: raw_window_handle::HasWindowHandle>(handle_owner: &T) {
    use raw_window_handle::RawWindowHandle;

    #[link(name = "user32")]
    extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, n_index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, n_index: i32, dw_new_long: isize) -> isize;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
    }

    let Ok(wh) = handle_owner.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(win32) = wh.as_raw() else {
        return;
    };
    let hwnd = win32.hwnd.get();

    const GWL_STYLE: i32 = -16;
    const WS_CAPTION: isize = 0x00C0_0000;
    const WS_SYSMENU: isize = 0x0008_0000;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        if (style & (WS_CAPTION | WS_SYSMENU)) != 0 {
            SetWindowLongPtrW(hwnd, GWL_STYLE, style & !(WS_CAPTION | WS_SYSMENU));
            SetWindowPos(
                hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn ensure_no_native_caption<T>(_handle_owner: &T) {}

/// Loads clean system sans typography (Windows Segoe UI Variable, macOS SF, Linux Inter/DejaVu/Noto).
pub fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let candidates: &[&str] = if cfg!(target_os = "windows") {
        &[
            r"C:\Windows\Fonts\SegUIVar.ttf",
            r"C:\Windows\Fonts\segoeui.ttf",
        ]
    } else if cfg!(target_os = "macos") {
        &[
            "/System/Library/Fonts/SFNS.ttf",
            "/System/Library/Fonts/Supplemental/Arial.ttf",
        ]
    } else {
        &[
            "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
            "/usr/share/fonts/TTF/Inter-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        ]
    };
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("ui_sans".to_owned(), FontData::from_owned(bytes));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "ui_sans".to_owned());
            break;
        }
    }
    ctx.set_fonts(fonts);
}

pub fn apply_design_system(ctx: &egui::Context) {
    setup_fonts(ctx);

    let mut style = (*ctx.style()).clone();
    style.visuals = egui::Visuals::dark();

    style.visuals.window_fill = SURFACE_MODAL;
    style.visuals.panel_fill = Color32::TRANSPARENT;
    style.visuals.extreme_bg_color = SURFACE_INPUT;
    style.visuals.faint_bg_color = SURFACE_SUBCARD;
    style.visuals.override_text_color = Some(TEXT_PRIMARY);

    style.visuals.widgets.noninteractive.bg_fill = SURFACE_CARD;
    style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_GLASS);
    style.visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    style.visuals.widgets.noninteractive.rounding = GlassRounding::same(RADIUS_MD);

    style.visuals.widgets.inactive.bg_fill = SURFACE_INPUT;
    style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_GLASS);
    style.visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    style.visuals.widgets.inactive.rounding = GlassRounding::same(RADIUS_SM);

    style.visuals.widgets.hovered.bg_fill = BTN_GLASS_HOVER;
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_SPECULAR);
    style.visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    style.visuals.widgets.hovered.rounding = GlassRounding::same(RADIUS_SM);

    style.visuals.widgets.active.bg_fill = SURFACE_INPUT;
    style.visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, ACCENT);
    style.visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    style.visuals.widgets.active.rounding = GlassRounding::same(RADIUS_SM);

    style.visuals.selection.bg_fill = ACCENT_TINT;
    style.visuals.selection.stroke = Stroke::new(1.5_f32, ACCENT);

    // 8px Grid Spacing
    style.spacing.item_spacing = Vec2::new(SPACE_1, SPACE_1);
    style.spacing.button_padding = Vec2::new(SPACE_2, SPACE_1);
    style.spacing.interact_size.y = CONTROL_HEIGHT;

    // Thin overlay scrollbar that fades in smoothly on hover/scroll
    style.spacing.scroll.floating = true;
    style.spacing.scroll.floating_allocated_width = 0.0;
    style.spacing.scroll.floating_width = 3.0;
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.bar_inner_margin = 4.0;
    style.spacing.scroll.bar_outer_margin = 2.0;
    style.spacing.scroll.dormant_background_opacity = 0.0;
    style.spacing.scroll.dormant_handle_opacity = 0.0;
    style.spacing.scroll.active_background_opacity = 0.10;
    style.spacing.scroll.active_handle_opacity = 0.55;
    style.spacing.scroll.interact_background_opacity = 0.20;
    style.spacing.scroll.interact_handle_opacity = 0.90;

    ctx.set_style(style);
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 {
        ((x as f32) + ((y as f32) - (x as f32)) * t).round().clamp(0.0, 255.0) as u8
    };
    Color32::from_rgba_premultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        mix(a.a(), b.a()),
    )
}

/// Paints the window shell background: translucent tint over native Mica/Acrylic, or clean dark fallback.
pub fn paint_window_shell(painter: &egui::Painter, rect: Rect, backdrop: BackdropKind) {
    let fill = if backdrop.is_native_translucent() {
        WINDOW_BACKDROP_TINT
    } else {
        WINDOW_BACKDROP_FALLBACK
    };

    // Soft subtle vertical gradient mesh across the window for gentle depth
    let top_col = fill;
    let bot_col = lerp_color(fill, Color32::from_rgba_premultiplied(8, 10, 16, fill.a()), 0.35);
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), top_col);
    mesh.colored_vertex(rect.right_top(), top_col);
    mesh.colored_vertex(rect.right_bottom(), bot_col);
    mesh.colored_vertex(rect.left_bottom(), bot_col);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    painter.add(Shape::mesh(mesh));

    // Crisp outer 1px glass edge around the borderless window
    painter.rect_stroke(rect.shrink(0.5), GlassRounding::same(RADIUS_MD), Stroke::new(1.0_f32, WINDOW_OUTER_BORDER));
}

/// Invisible 6px border & corner handles allowing smooth dragging resize on a borderless window.
pub fn handle_window_resize_edges(ctx: &egui::Context) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    if is_maximized {
        return;
    }

    let screen = ctx.screen_rect();
    let e = 6.0_f32;
    let c = 12.0_f32;

    let zones: [(&str, Rect, ResizeDirection, egui::CursorIcon); 8] = [
        ("rs_nw", Rect::from_min_max(screen.min, Pos2::new(screen.left() + c, screen.top() + c)), ResizeDirection::NorthWest, egui::CursorIcon::ResizeNwSe),
        ("rs_ne", Rect::from_min_max(Pos2::new(screen.right() - c, screen.top()), Pos2::new(screen.right(), screen.top() + c)), ResizeDirection::NorthEast, egui::CursorIcon::ResizeNeSw),
        ("rs_sw", Rect::from_min_max(Pos2::new(screen.left(), screen.bottom() - c), Pos2::new(screen.left() + c, screen.bottom())), ResizeDirection::SouthWest, egui::CursorIcon::ResizeNeSw),
        ("rs_se", Rect::from_min_max(Pos2::new(screen.right() - c, screen.bottom() - c), screen.max), ResizeDirection::SouthEast, egui::CursorIcon::ResizeNwSe),
        ("rs_n", Rect::from_min_max(Pos2::new(screen.left() + c, screen.top()), Pos2::new(screen.right() - c, screen.top() + e)), ResizeDirection::North, egui::CursorIcon::ResizeVertical),
        ("rs_s", Rect::from_min_max(Pos2::new(screen.left() + c, screen.bottom() - e), Pos2::new(screen.right() - c, screen.bottom())), ResizeDirection::South, egui::CursorIcon::ResizeVertical),
        ("rs_w", Rect::from_min_max(Pos2::new(screen.left(), screen.top() + c), Pos2::new(screen.left() + e, screen.bottom() - c)), ResizeDirection::West, egui::CursorIcon::ResizeHorizontal),
        ("rs_e", Rect::from_min_max(Pos2::new(screen.right() - e, screen.top() + c), Pos2::new(screen.right(), screen.bottom() - c)), ResizeDirection::East, egui::CursorIcon::ResizeHorizontal),
    ];

    for (id_name, rect, dir, cursor) in zones {
        egui::Area::new(Id::new(id_name))
            .order(egui::Order::Foreground)
            .fixed_pos(rect.min)
            .show(ctx, |ui| {
                let (_, resp) = ui.allocate_exact_size(rect.size(), Sense::click_and_drag());
                if resp.hovered() || resp.dragged() {
                    ctx.set_cursor_icon(cursor);
                }
                if resp.drag_started() || resp.is_pointer_button_down_on() {
                    ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
                }
            });
    }
}

/// Integrated glass title bar with HoneyCrypt badge, drag-to-move, double-click maximize, and min/max/close controls.
pub fn render_custom_title_bar(ui: &mut Ui, ctx: &egui::Context, backdrop: BackdropKind) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    let bar_w = ui.available_width();
    let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, TITLEBAR_HEIGHT), Sense::hover());

    // Drag region excludes right-side window buttons (3 * 40px + 8px gap)
    let controls_w = 128.0_f32;
    let drag_rect = Rect::from_min_max(
        bar_rect.min,
        Pos2::new((bar_rect.right() - controls_w).max(bar_rect.left() + 40.0), bar_rect.bottom()),
    );
    let drag_resp = ui.interact(drag_rect, Id::new("titlebar_drag"), Sense::click_and_drag());
    if drag_resp.drag_started() {
        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
    }
    if drag_resp.double_clicked() {
        ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
    }

    let p = ui.painter();

    // Brand hex-shield mark
    let icon_center = Pos2::new(bar_rect.left() + 14.0, bar_rect.center().y);
    draw_honey_hex_icon(p, icon_center, 9.0, ACCENT);

    // Title & subtitle
    let title_pos = Pos2::new(bar_rect.left() + 32.0, bar_rect.center().y);
    let title_galley = p.layout_no_wrap(
        "HoneyCrypt".to_owned(),
        FontId::proportional(FONT_SIZE_TITLE),
        TEXT_PRIMARY,
    );
    let title_w = title_galley.size().x;
    p.galley(
        Pos2::new(title_pos.x, title_pos.y - title_galley.size().y * 0.5),
        title_galley,
        TEXT_PRIMARY,
    );

    let subtitle_text = format!("v1.2 · Zero-Leak Vault · {}", backdrop.label());
    let sub_pos = Pos2::new(title_pos.x + title_w + 12.0, bar_rect.center().y);
    p.text(
        sub_pos,
        Align2::LEFT_CENTER,
        subtitle_text,
        FontId::proportional(FONT_SIZE_HINT),
        TEXT_MUTED,
    );

    // Window buttons (Minimize, Maximize/Restore, Close)
    let btn_w = 38.0_f32;
    let btn_h = 30.0_f32;
    let y0 = bar_rect.center().y - btn_h * 0.5;
    let close_rect = Rect::from_min_size(Pos2::new(bar_rect.right() - btn_w, y0), Vec2::new(btn_w, btn_h));
    let max_rect = Rect::from_min_size(Pos2::new(close_rect.left() - btn_w - 4.0, y0), Vec2::new(btn_w, btn_h));
    let min_rect = Rect::from_min_size(Pos2::new(max_rect.left() - btn_w - 4.0, y0), Vec2::new(btn_w, btn_h));

    if titlebar_icon_btn(ui, "tb_min", min_rect, false, |p, c, col| {
        p.line_segment([Pos2::new(c.x - 5.0, c.y + 1.0), Pos2::new(c.x + 5.0, c.y + 1.0)], Stroke::new(1.3_f32, col));
    }) {
        ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
    }

    if titlebar_icon_btn(ui, "tb_max", max_rect, false, |p, c, col| {
        if is_maximized {
            let back = Rect::from_center_size(c + Vec2::new(1.5, -1.5), Vec2::splat(8.0));
            let front = Rect::from_center_size(c + Vec2::new(-1.5, 1.5), Vec2::splat(8.0));
            p.rect_stroke(back, GlassRounding::same(1.5), Stroke::new(1.2_f32, col));
            p.rect_filled(front, GlassRounding::same(1.5), WINDOW_BACKDROP_FALLBACK);
            p.rect_stroke(front, GlassRounding::same(1.5), Stroke::new(1.2_f32, col));
        } else {
            let sq = Rect::from_center_size(c, Vec2::splat(9.0));
            p.rect_stroke(sq, GlassRounding::same(1.5), Stroke::new(1.2_f32, col));
        }
    }) {
        ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_maximized));
    }

    if titlebar_icon_btn(ui, "tb_close", close_rect, true, |p, c, col| {
        let r = 4.5_f32;
        p.line_segment([Pos2::new(c.x - r, c.y - r), Pos2::new(c.x + r, c.y + r)], Stroke::new(1.4_f32, col));
        p.line_segment([Pos2::new(c.x + r, c.y - r), Pos2::new(c.x - r, c.y + r)], Stroke::new(1.4_f32, col));
    }) {
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    // Subtle hairline separator under title bar
    ui.painter().line_segment(
        [
            Pos2::new(bar_rect.left(), bar_rect.bottom()),
            Pos2::new(bar_rect.right(), bar_rect.bottom()),
        ],
        Stroke::new(1.0_f32, rgba(255, 255, 255, 18)),
    );
}

fn titlebar_icon_btn(
    ui: &mut Ui,
    id_name: &str,
    rect: Rect,
    is_close: bool,
    draw_icon: impl FnOnce(&egui::Painter, Pos2, Color32),
) -> bool {
    let resp = ui.interact(rect, Id::new(id_name), Sense::click());
    let hover_t = ui.ctx().animate_bool_with_time(Id::new((id_name, "hov")), resp.hovered(), ANIM_SECS);
    let hover_bg = if is_close { SEMANTIC_DANGER } else { BTN_GHOST_HOVER };
    let bg = lerp_color(Color32::TRANSPARENT, hover_bg, hover_t);
    let icon_col = if is_close && resp.hovered() {
        TEXT_PRIMARY
    } else {
        lerp_color(TEXT_SECONDARY, TEXT_PRIMARY, hover_t)
    };

    let p = ui.painter();
    p.rect_filled(rect, GlassRounding::same(RADIUS_SM), bg);
    draw_icon(p, rect.center(), icon_col);

    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

fn draw_honey_hex_icon(p: &egui::Painter, center: Pos2, radius: f32, col: Color32) {
    let mut pts = Vec::with_capacity(6);
    for i in 0..6 {
        let a = (i as f32) * std::f32::consts::TAU / 6.0 - FRAC_PI_2;
        pts.push(Pos2::new(center.x + radius * a.cos(), center.y + radius * a.sin()));
    }
    p.add(Shape::convex_polygon(pts, ACCENT_TINT, Stroke::new(1.5_f32, col)));
    p.circle_filled(center, 2.3, col);
}

// ---------------------------------------------------------------------------
// Glassmorphism Card & Nested Card
// ---------------------------------------------------------------------------
pub fn glass_card(ui: &mut Ui, title: Option<&str>, add_contents: impl FnOnce(&mut Ui)) {
    render_card_impl(ui, title, SURFACE_CARD, RADIUS_LG, SPACE_2, add_contents);
}

pub fn glass_subcard(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    render_card_impl(ui, None, SURFACE_SUBCARD, RADIUS_MD, SPACE_2, add_contents);
}

fn render_card_impl(
    ui: &mut Ui,
    title: Option<&str>,
    fill: Color32,
    radius: f32,
    pad: f32,
    add_contents: impl FnOnce(&mut Ui),
) {
    let outer_w = ui.available_width();
    let inner_w = (outer_w - pad * 2.0 - 2.0).max(160.0);

    let bg_slot = ui.painter().add(Shape::Noop);
    let resp = Frame::none().inner_margin(Margin::same(pad)).show(ui, |ui| {
        ui.set_width(inner_w);
        ui.set_max_width(inner_w);
        if let Some(t) = title {
            ui.label(
                egui::RichText::new(t)
                    .font(FontId::proportional(FONT_SIZE_SECTION))
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(SPACE_1);
        }
        add_contents(ui);
    });

    let rect = resp.response.rect;
    let shapes = vec![
        // Soft ambient elevation shadow
        Shape::rect_filled(
            rect.translate(Vec2::new(0.0, 3.0)).expand(1.5),
            GlassRounding::same(radius + 1.5),
            SHADOW_SOFT,
        ),
        // Translucent frosted card body (~10% white)
        Shape::rect_filled(rect, GlassRounding::same(radius), fill),
        // 1px subtle frosted border (~14% white)
        Shape::rect_stroke(rect, GlassRounding::same(radius), Stroke::new(1.0_f32, BORDER_GLASS)),
        // Top specular rim highlight
        Shape::line_segment(
            [
                Pos2::new(rect.left() + radius, rect.top() + 0.8),
                Pos2::new(rect.right() - radius, rect.top() + 0.8),
            ],
            Stroke::new(1.0_f32, BORDER_SPECULAR),
        ),
    ];
    ui.painter().set(bg_slot, Shape::Vec(shapes));
}

// ---------------------------------------------------------------------------
// Segmented Pill Tabs with Sliding Active Indicator
// ---------------------------------------------------------------------------
pub fn segmented_tabs<T: Copy + PartialEq>(
    ui: &mut Ui,
    id_salt: &str,
    items: &[(T, &str)],
    active: &mut T,
) {
    let total_w = ui.available_width();
    let rail_h = 44.0_f32;
    let pad = 4.0_f32;
    let (rail_rect, _) = ui.allocate_exact_size(Vec2::new(total_w, rail_h), Sense::hover());

    let p = ui.painter();
    p.rect_filled(rail_rect, GlassRounding::same(RADIUS_MD), SURFACE_TAB_RAIL);
    p.rect_stroke(rail_rect, GlassRounding::same(RADIUS_MD), Stroke::new(1.0_f32, BORDER_GLASS));

    let count = items.len().max(1) as f32;
    let inner_rect = rail_rect.shrink(pad);
    let seg_w = inner_rect.width() / count;

    let active_idx = items
        .iter()
        .position(|(v, _)| *v == *active)
        .unwrap_or(0) as f32;
    let target_x = inner_rect.left() + active_idx * seg_w;
    let anim_x = ui
        .ctx()
        .animate_value_with_time(Id::new((id_salt, "slide_x")), target_x, ANIM_SECS);

    let pill_rect = Rect::from_min_size(
        Pos2::new(anim_x, inner_rect.top()),
        Vec2::new(seg_w, inner_rect.height()),
    );
    ui.painter().rect_filled(pill_rect, GlassRounding::same(RADIUS_SM + 1.0), ACCENT);

    for (idx, (val, label)) in items.iter().enumerate() {
        let seg_rect = Rect::from_min_size(
            Pos2::new(inner_rect.left() + (idx as f32) * seg_w, inner_rect.top()),
            Vec2::new(seg_w, inner_rect.height()),
        );
        let resp = ui.interact(seg_rect, Id::new((id_salt, idx)), Sense::click());
        let is_selected = *val == *active;
        let hov_t = ui.ctx().animate_bool_with_time(
            Id::new((id_salt, "tab_hov", idx)),
            resp.hovered() && !is_selected,
            ANIM_SECS,
        );

        if !is_selected && hov_t > 0.01 {
            ui.painter().rect_filled(
                seg_rect.shrink(1.0),
                GlassRounding::same(RADIUS_SM),
                lerp_color(Color32::TRANSPARENT, BTN_GHOST_HOVER, hov_t),
            );
        }

        let sel_t = ui.ctx().animate_bool_with_time(
            Id::new((id_salt, "tab_sel", idx)),
            is_selected,
            ANIM_SECS,
        );
        let text_col = lerp_color(
            lerp_color(TEXT_SECONDARY, TEXT_PRIMARY, hov_t),
            TEXT_ON_ACCENT,
            sel_t,
        );

        ui.painter().text(
            seg_rect.center(),
            Align2::CENTER_CENTER,
            *label,
            FontId::proportional(FONT_SIZE_BODY),
            text_col,
        );

        if resp.hovered() && ui.is_enabled() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if resp.clicked() {
            *active = *val;
        }
    }
}

// ---------------------------------------------------------------------------
// Buttons (Primary, Secondary, Ghost, Danger) with 135ms Animations
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

pub fn themed_button(
    ui: &mut Ui,
    label: &str,
    variant: ButtonVariant,
    min_size: Vec2,
) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(min_size, Sense::click());
    if ui.is_rect_visible(rect) {
        let enabled = ui.is_enabled();
        let hov_t = ui.ctx().animate_bool_with_time(
            response.id.with("hov"),
            enabled && response.hovered(),
            ANIM_SECS,
        );
        let press_t = ui.ctx().animate_bool_with_time(
            response.id.with("prs"),
            enabled && response.is_pointer_button_down_on(),
            0.09,
        );

        let (fill, stroke, text_col) = if !enabled {
            (BTN_DISABLED, Stroke::new(1.0_f32, BORDER_GLASS), TEXT_MUTED)
        } else {
            match variant {
                ButtonVariant::Primary => {
                    let f = lerp_color(lerp_color(ACCENT, ACCENT_HOVER, hov_t), ACCENT_PRESSED, press_t);
                    (f, Stroke::new(1.0_f32, lerp_color(ACCENT, ACCENT_HOVER, hov_t)), TEXT_ON_ACCENT)
                }
                ButtonVariant::Secondary => {
                    let f = lerp_color(lerp_color(BTN_GLASS_IDLE, BTN_GLASS_HOVER, hov_t), BTN_GLASS_PRESSED, press_t);
                    let b = lerp_color(BORDER_GLASS, BORDER_SPECULAR, hov_t);
                    (f, Stroke::new(1.0_f32, b), TEXT_PRIMARY)
                }
                ButtonVariant::Ghost => {
                    let f = lerp_color(Color32::TRANSPARENT, BTN_GHOST_HOVER, hov_t);
                    let b = lerp_color(Color32::TRANSPARENT, BORDER_GLASS, hov_t);
                    let tc = lerp_color(TEXT_SECONDARY, TEXT_PRIMARY, hov_t);
                    (f, Stroke::new(1.0_f32, b), tc)
                }
                ButtonVariant::Danger => {
                    let f = lerp_color(SEMANTIC_DANGER, SEMANTIC_DANGER_HOVER, hov_t);
                    (f, Stroke::new(1.0_f32, SEMANTIC_DANGER_HOVER), TEXT_PRIMARY)
                }
            }
        };

        let p = ui.painter();
        p.rect(rect, GlassRounding::same(RADIUS_SM), fill, stroke);
        p.text(
            rect.center(),
            Align2::CENTER_CENTER,
            label,
            FontId::proportional(FONT_SIZE_BODY),
            text_col,
        );
    }

    if response.hovered() && ui.is_enabled() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response
}

// ---------------------------------------------------------------------------
// Custom Toggle Switch (replaces plain checkbox on 8px grid)
// ---------------------------------------------------------------------------
pub fn glass_toggle(ui: &mut Ui, id_salt: &str, on: &mut bool, label: &str) {
    ui.horizontal(|ui| {
        let track_size = Vec2::new(38.0, 20.0);
        let (rect, resp) = ui.allocate_exact_size(track_size, Sense::click());
        if resp.clicked() {
            *on = !*on;
        }
        if resp.hovered() && ui.is_enabled() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }

        let t = ui.ctx().animate_bool_with_time(Id::new((id_salt, "tog")), *on, ANIM_SECS);
        let track_col = lerp_color(SURFACE_INPUT, ACCENT, t);
        let stroke_col = lerp_color(BORDER_GLASS, ACCENT, t);

        let p = ui.painter();
        p.rect(rect, GlassRounding::same(10.0), track_col, Stroke::new(1.0_f32, stroke_col));

        let knob_x = rect.left() + 10.0 + t * (rect.width() - 20.0);
        let knob_col = lerp_color(TEXT_SECONDARY, TEXT_ON_ACCENT, t);
        p.circle_filled(Pos2::new(knob_x, rect.center().y), 7.0, knob_col);

        ui.add_space(SPACE_1);
        let lbl_resp = ui.add(
            egui::Label::new(egui::RichText::new(label).size(FONT_SIZE_BODY).color(TEXT_PRIMARY))
                .sense(Sense::click()),
        );
        if lbl_resp.clicked() {
            *on = !*on;
        }
    });
}

// ---------------------------------------------------------------------------
// Translucent Text Input (40px height, animated amber focus ring)
// ---------------------------------------------------------------------------
pub fn themed_text_input(
    ui: &mut Ui,
    id_salt: &str,
    value: &mut String,
    hint: &str,
    password_mask: bool,
    width: f32,
) -> egui::Response {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, CONTROL_HEIGHT), Sense::hover());
    let bg_slot = ui.painter().add(Shape::Noop);

    let text_rect = rect.shrink2(Vec2::new(12.0, 9.0));
    let mut child_ui = ui.new_child(egui::UiBuilder::new().max_rect(text_rect).layout(Layout::left_to_right(Align::Center)));
    let edit_resp = child_ui.add_sized(
        text_rect.size(),
        egui::TextEdit::singleline(value)
            .id_source(id_salt)
            .frame(false)
            .password(password_mask)
            .hint_text(egui::RichText::new(hint).color(TEXT_MUTED))
            .font(FontId::proportional(FONT_SIZE_BODY)),
    );

    let focus_t = ui.ctx().animate_bool_with_time(
        Id::new((id_salt, "focus")),
        edit_resp.has_focus(),
        ANIM_SECS,
    );
    let hov_t = ui.ctx().animate_bool_with_time(
        Id::new((id_salt, "in_hov")),
        edit_resp.hovered(),
        ANIM_SECS,
    );

    let border_col = lerp_color(
        lerp_color(BORDER_GLASS, BORDER_SPECULAR, hov_t),
        ACCENT,
        focus_t,
    );
    let stroke_w = 1.0 + 0.6 * focus_t;

    let mut shapes = vec![Shape::rect_filled(rect, GlassRounding::same(RADIUS_SM), SURFACE_INPUT)];
    if focus_t > 0.02 {
        shapes.push(Shape::rect_stroke(
            rect.expand(1.5),
            GlassRounding::same(RADIUS_SM + 1.5),
            Stroke::new(2.0_f32, lerp_color(Color32::TRANSPARENT, ACCENT_FOCUS_GLOW, focus_t)),
        ));
    }
    shapes.push(Shape::rect_stroke(
        rect,
        GlassRounding::same(RADIUS_SM),
        Stroke::new(stroke_w, border_col),
    ));
    ui.painter().set(bg_slot, Shape::Vec(shapes));

    edit_resp
}

// ---------------------------------------------------------------------------
// Password Input with Vector Eye Icon Toggle + Strength Meter Bar
// ---------------------------------------------------------------------------
pub fn password_input_with_strength(
    ui: &mut Ui,
    id_salt: &str,
    label: &str,
    password: &mut String,
    visible: &mut bool,
    show_strength: bool,
) {
    ui.label(egui::RichText::new(label).size(FONT_SIZE_HINT).color(TEXT_SECONDARY));

    let row_w = ui.available_width();
    let spacing = ui.spacing().item_spacing.x;
    let eye_btn_w = CONTROL_HEIGHT;
    let input_w = (row_w - eye_btn_w - spacing).max(120.0);

    ui.allocate_ui_with_layout(
        Vec2::new(row_w, CONTROL_HEIGHT),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_max_width(row_w);
            themed_text_input(ui, id_salt, password, "Enter password", !*visible, input_w);

            let (btn_rect, btn_resp) =
                ui.allocate_exact_size(Vec2::splat(CONTROL_HEIGHT), Sense::click());
            let hov_t = ui.ctx().animate_bool_with_time(
                Id::new((id_salt, "eye_hov")),
                btn_resp.hovered(),
                ANIM_SECS,
            );
            let bg = lerp_color(BTN_GLASS_IDLE, BTN_GLASS_HOVER, hov_t);
            let border = lerp_color(BORDER_GLASS, BORDER_SPECULAR, hov_t);
            let icon_col = if *visible {
                ACCENT
            } else {
                lerp_color(TEXT_SECONDARY, TEXT_PRIMARY, hov_t)
            };

            let p = ui.painter();
            p.rect(btn_rect, GlassRounding::same(RADIUS_SM), bg, Stroke::new(1.0_f32, border));
            draw_eye_icon(p, btn_rect.center(), *visible, icon_col);

            if btn_resp.hovered() && ui.is_enabled() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if btn_resp.clicked() {
                *visible = !*visible;
            }
        },
    );

    if show_strength && !password.is_empty() {
        let (score, level, lbl, _) = calculate_strength(password);
        let col = match level {
            StrengthLevel::Empty => TEXT_MUTED,
            StrengthLevel::Weak => SEMANTIC_DANGER,
            StrengthLevel::Medium => ACCENT,
            StrengthLevel::Strong | StrengthLevel::VeryStrong => SEMANTIC_SUCCESS,
        };
        ui.add_space(4.0);
        let bar_w = ui.available_width();
        let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, 5.0), Sense::hover());
        let p = ui.painter();
        p.rect_filled(bar_rect, GlassRounding::same(2.5), SURFACE_INPUT);
        let target_frac = (score as f32 / 7.0).clamp(0.08, 1.0);
        let anim_frac = ui.ctx().animate_value_with_time(
            Id::new((id_salt, "str_w")),
            target_frac,
            ANIM_SECS,
        );
        let fill_rect = Rect::from_min_size(bar_rect.min, Vec2::new(anim_frac * bar_rect.width(), 5.0));
        p.rect_filled(fill_rect, GlassRounding::same(2.5), col);
        ui.label(egui::RichText::new(format!("Strength: {lbl}")).size(FONT_SIZE_HINT).color(col));
    }
}

fn draw_eye_icon(p: &egui::Painter, c: Pos2, revealed: bool, col: Color32) {
    let w = 8.5_f32;
    let h = 4.8_f32;
    let mut upper = Vec::with_capacity(9);
    let mut lower = Vec::with_capacity(9);
    for i in 0..=8 {
        let t = (i as f32 / 8.0) * 2.0 - 1.0; // -1..1
        let x = c.x + t * w;
        let arc = (1.0 - t * t) * h;
        upper.push(Pos2::new(x, c.y - arc));
        lower.push(Pos2::new(x, c.y + arc));
    }
    let st = Stroke::new(1.4_f32, col);
    p.add(Shape::line(upper, st));
    p.add(Shape::line(lower, st));
    p.circle_stroke(c, 2.4, st);

    if !revealed {
        p.line_segment(
            [Pos2::new(c.x - 7.0, c.y + 6.0), Pos2::new(c.x + 7.0, c.y - 6.0)],
            Stroke::new(1.6_f32, col),
        );
    }
}

// ---------------------------------------------------------------------------
// Drag-and-Drop File / Folder Zone (dashed glass border + hover highlight)
// ---------------------------------------------------------------------------
fn paint_dashed_rounded_rect(painter: &egui::Painter, rect: Rect, radius: f32, stroke: Stroke) {
    let r = radius.min(rect.width() * 0.4).min(rect.height() * 0.4);
    let mut pts = Vec::with_capacity(32);
    let corners = [
        (Pos2::new(rect.right() - r, rect.top() + r), -FRAC_PI_2, 0.0),
        (Pos2::new(rect.right() - r, rect.bottom() - r), 0.0, FRAC_PI_2),
        (Pos2::new(rect.left() + r, rect.bottom() - r), FRAC_PI_2, std::f32::consts::PI),
        (
            Pos2::new(rect.left() + r, rect.top() + r),
            std::f32::consts::PI,
            std::f32::consts::PI + FRAC_PI_2,
        ),
    ];
    for (center, a0, a1) in corners {
        for i in 0..=4 {
            let a = a0 + (a1 - a0) * (i as f32 / 4.0);
            pts.push(Pos2::new(center.x + r * a.cos(), center.y + r * a.sin()));
        }
    }
    if let Some(&first) = pts.first() {
        pts.push(first);
    }
    let shapes = Shape::dashed_line(&pts, stroke, 6.0, 4.0);
    for s in shapes {
        painter.add(s);
    }
}

/// Renders a dashed glass drag-and-drop file/folder picker row (40px height).
/// Returns an optional status message if a directory was dropped onto a file-only zone.
pub fn path_drop_zone(
    ui: &mut Ui,
    id_salt: &str,
    label: &str,
    path: &mut Option<PathBuf>,
    allow_folder: bool,
    allow_clear: bool,
    dialog_title: &str,
) -> Option<String> {
    ui.label(egui::RichText::new(label).size(FONT_SIZE_HINT).color(TEXT_SECONDARY));

    let row_w = ui.available_width();
    let spacing = ui.spacing().item_spacing.x;
    let file_btn_w = 82.0_f32;
    let folder_btn_w = 82.0_f32;
    let clear_btn_w = 68.0_f32;
    let has_clear = allow_clear && path.is_some();

    let buttons_w = file_btn_w
        + if allow_folder { spacing + folder_btn_w } else { 0.0 }
        + if has_clear { spacing + clear_btn_w } else { 0.0 };
    let zone_w = (row_w - buttons_w - spacing).max(120.0);

    let mut drop_warning: Option<String> = None;

    ui.allocate_ui_with_layout(
        Vec2::new(row_w, CONTROL_HEIGHT),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_max_width(row_w);

            let (zone_rect, zone_resp) =
                ui.allocate_exact_size(Vec2::new(zone_w, CONTROL_HEIGHT), Sense::click());

            let os_dragging = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
            let pointer_in_zone = ui.rect_contains_pointer(zone_rect)
                || ui
                    .ctx()
                    .input(|i| i.pointer.latest_pos().is_some_and(|pos| zone_rect.contains(pos)));
            let drag_over = os_dragging && pointer_in_zone;

            if pointer_in_zone {
                let dropped: Vec<PathBuf> = ui.ctx().input(|i| {
                    i.raw
                        .dropped_files
                        .iter()
                        .filter_map(|f| f.path.clone())
                        .collect()
                });
                if let Some(first_drop) = dropped.into_iter().next() {
                    if !allow_folder && first_drop.is_dir() {
                        drop_warning = Some("Folders are not allowed in this file-only field.".into());
                    } else {
                        *path = Some(first_drop);
                    }
                }
            }

            let hl_t = ui.ctx().animate_bool_with_time(
                Id::new((id_salt, "dz_hl")),
                drag_over || zone_resp.hovered(),
                ANIM_SECS,
            );
            let fill = lerp_color(SURFACE_INPUT, ACCENT_TINT, if drag_over { 0.85 } else { hl_t * 0.35 });
            let border = lerp_color(BORDER_DASHED, ACCENT, if drag_over { 1.0 } else { hl_t * 0.75 });

            let p = ui.painter();
            p.rect_filled(zone_rect, GlassRounding::same(RADIUS_SM), fill);
            paint_dashed_rounded_rect(p, zone_rect.shrink(0.5), RADIUS_SM, Stroke::new(1.1_f32, border));

            let (display_text, text_col) = match path {
                Some(sel) => {
                    let prefix = if sel.is_dir() { "[Folder] " } else { "" };
                    let name = sel
                        .file_name()
                        .and_then(|s| s.to_str())
                        .map(|s| s.to_owned())
                        .unwrap_or_else(|| sel.display().to_string());
                    (format!("{prefix}{name}"), TEXT_PRIMARY)
                }
                None => {
                    let placeholder = if drag_over {
                        "Drop here to select..."
                    } else if allow_folder {
                        "Drop file or folder here, or browse"
                    } else {
                        "Drop file here, or browse"
                    };
                    (placeholder.to_owned(), if drag_over { ACCENT } else { TEXT_MUTED })
                }
            };

            let inner_rect = zone_rect.shrink2(Vec2::new(12.0, 8.0));
            let mut label_ui = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(inner_rect)
                    .layout(Layout::left_to_right(Align::Center)),
            );
            label_ui.add(
                egui::Label::new(egui::RichText::new(display_text).size(FONT_SIZE_BODY).color(text_col))
                    .truncate(),
            );

            if zone_resp.hovered() && ui.is_enabled() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if zone_resp.clicked() {
                if let Some(picked) = rfd::FileDialog::new().set_title(dialog_title).pick_file() {
                    *path = Some(picked);
                }
            }

            let file_lbl = if allow_folder { "File..." } else { "Browse" };
            if themed_button(ui, file_lbl, ButtonVariant::Secondary, Vec2::new(file_btn_w, CONTROL_HEIGHT))
                .clicked()
            {
                if let Some(picked) = rfd::FileDialog::new().set_title(dialog_title).pick_file() {
                    *path = Some(picked);
                }
            }

            if allow_folder
                && themed_button(
                    ui,
                    "Folder...",
                    ButtonVariant::Secondary,
                    Vec2::new(folder_btn_w, CONTROL_HEIGHT),
                )
                .clicked()
            {
                if let Some(picked) = rfd::FileDialog::new()
                    .set_title("Select Folder")
                    .pick_folder()
                {
                    *path = Some(picked);
                }
            }

            if has_clear
                && themed_button(ui, "Clear", ButtonVariant::Ghost, Vec2::new(clear_btn_w, CONTROL_HEIGHT))
                    .clicked()
            {
                *path = None;
            }
        },
    );

    drop_warning
}

// ---------------------------------------------------------------------------
// Status Banner + Animated Progress Bar
// ---------------------------------------------------------------------------
pub fn status_progress_area(
    ui: &mut Ui,
    progress: f32,
    status_text: &str,
    is_error: bool,
    busy: bool,
    time_sec: f64,
    toast_text: Option<&str>,
) {
    let w = ui.available_width();
    let box_h = 44.0_f32;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, box_h), Sense::hover());

    let p = ui.painter();
    p.rect_filled(rect, GlassRounding::same(RADIUS_MD), SURFACE_CARD);
    p.rect_stroke(rect, GlassRounding::same(RADIUS_MD), Stroke::new(1.0_f32, BORDER_GLASS));

    let dot_col = if busy {
        ACCENT
    } else if is_error {
        SEMANTIC_DANGER
    } else if progress >= 0.99 {
        SEMANTIC_SUCCESS
    } else {
        TEXT_MUTED
    };

    let dot_pos = Pos2::new(rect.left() + 14.0, rect.top() + 14.0);
    p.circle_filled(dot_pos, 3.8, dot_col);

    p.text(
        Pos2::new(rect.left() + 26.0, rect.top() + 14.0),
        Align2::LEFT_CENTER,
        status_text,
        FontId::proportional(FONT_SIZE_HINT),
        if is_error { SEMANTIC_DANGER_SOFT } else { TEXT_SECONDARY },
    );

    if let Some(toast) = toast_text {
        p.text(
            Pos2::new(rect.right() - 14.0, rect.top() + 14.0),
            Align2::RIGHT_CENTER,
            toast,
            FontId::proportional(FONT_SIZE_HINT),
            ACCENT,
        );
    }

    let bar_rect = Rect::from_min_max(
        Pos2::new(rect.left() + 14.0, rect.bottom() - 13.0),
        Pos2::new(rect.right() - 14.0, rect.bottom() - 8.0),
    );
    p.rect_filled(bar_rect, GlassRounding::same(2.5), SURFACE_INPUT);

    if busy {
        let phase = ((time_sec * 0.65) % 1.0) as f32;
        let seg_w = bar_rect.width() * 0.28;
        let start_x = bar_rect.left() + (bar_rect.width() + seg_w) * phase - seg_w;
        let clamped_left = start_x.max(bar_rect.left());
        let clamped_right = (start_x + seg_w).min(bar_rect.right());
        if clamped_right > clamped_left {
            let r = Rect::from_min_max(
                Pos2::new(clamped_left, bar_rect.top()),
                Pos2::new(clamped_right, bar_rect.bottom()),
            );
            p.rect_filled(r, GlassRounding::same(2.5), ACCENT);
        }
    } else if progress > 0.0 {
        let fill_w = progress.clamp(0.0, 1.0) * bar_rect.width();
        let r = Rect::from_min_size(bar_rect.min, Vec2::new(fill_w, bar_rect.height()));
        let bar_col = if is_error { SEMANTIC_DANGER } else { SEMANTIC_SUCCESS };
        p.rect_filled(r, GlassRounding::same(2.5), bar_col);
    }
}
