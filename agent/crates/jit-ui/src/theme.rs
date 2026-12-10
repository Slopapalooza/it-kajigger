//! Colors in the Windows 11 style: a light and a dark palette taken from the Windows 11 themes, the brand violet as
//! the accent (so the windows read as IT's tool, and no accent a user picked can look like a status), the status
//! tones (the brand kit's status lights), and high contrast. With a high contrast theme on, every
//! color comes from the theme itself and the windows draw nothing of their own beyond plain borders.

use crate::model::Tone;

/// A GDI color, `0x00BBGGRR`.
pub type Color = u32;

/// The brand violet (`#6B4EFF`). The brand, never a status.
pub const VIOLET: Color = rgb(0x6B, 0x4E, 0xFF);

pub const fn rgb(r: u8, g: u8, b: u8) -> Color {
    r as u32 | (g as u32) << 8 | (b as u32) << 16
}

/// `a` over `b`, with `a` at `percent` opacity.
pub fn mix(a: Color, b: Color, percent: u32) -> Color {
    let percent = percent.min(100);
    let part = |shift: u32| (((a >> shift) & 0xFF) * percent + ((b >> shift) & 0xFF) * (100 - percent) + 50) / 100;
    part(0) | part(8) << 8 | part(16) << 16
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Light,
    Dark,
    HighContrast,
}

/// Every color a window draws with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub mode: Mode,
    /// The window's own surface (the layer under the cards).
    pub base: Color,
    pub card: Color,
    pub stroke: Color,
    /// Buttons and text boxes.
    pub control: Color,
    pub control_hover: Color,
    pub control_pressed: Color,
    pub control_stroke: Color,
    /// The darker bottom edge of a button or a text box.
    pub control_bottom: Color,
    /// A text box with the focus.
    pub field_focused: Color,
    pub text: Color,
    pub text2: Color,
    pub disabled: Color,
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_pressed: Color,
    pub accent_text: Color,
    /// The selected row of a list.
    pub selection: Color,
}

impl Palette {
    pub fn light() -> Palette {
        let base = rgb(0xF3, 0xF3, 0xF3);
        Palette {
            mode: Mode::Light,
            base,
            card: rgb(0xFB, 0xFB, 0xFB),
            stroke: rgb(0xE5, 0xE5, 0xE5),
            control: rgb(0xFD, 0xFD, 0xFD),
            control_hover: rgb(0xF6, 0xF6, 0xF6),
            control_pressed: rgb(0xF0, 0xF0, 0xF0),
            control_stroke: rgb(0xE0, 0xE0, 0xE0),
            control_bottom: rgb(0xC4, 0xC4, 0xC4),
            field_focused: rgb(0xFF, 0xFF, 0xFF),
            text: rgb(0x1A, 0x1A, 0x1A),
            text2: rgb(0x5D, 0x5D, 0x5D),
            disabled: rgb(0xA0, 0xA0, 0xA0),
            // The brand violet and two darker steps of its scale; white text on it passes WCAG AA (5.0:1).
            accent: VIOLET,
            accent_hover: rgb(0x56, 0x37, 0xE0),
            accent_pressed: rgb(0x45, 0x2D, 0xB4),
            accent_text: rgb(0xFF, 0xFF, 0xFF),
            selection: rgb(0xEE, 0xEE, 0xEE),
        }
    }

    pub fn dark() -> Palette {
        let base = rgb(0x20, 0x20, 0x20);
        Palette {
            mode: Mode::Dark,
            base,
            card: rgb(0x2B, 0x2B, 0x2B),
            stroke: rgb(0x3A, 0x3A, 0x3A),
            control: rgb(0x37, 0x37, 0x37),
            control_hover: rgb(0x3C, 0x3C, 0x3C),
            control_pressed: rgb(0x30, 0x30, 0x30),
            control_stroke: rgb(0x42, 0x42, 0x42),
            control_bottom: rgb(0x5A, 0x5A, 0x5A),
            field_focused: rgb(0x1F, 0x1F, 0x1F),
            text: rgb(0xFF, 0xFF, 0xFF),
            text2: rgb(0xC8, 0xC8, 0xC8),
            disabled: rgb(0x78, 0x78, 0x78),
            // A light step of the brand violet scale, which reads on dark surfaces, with the brand's night text.
            accent: rgb(0xB7, 0xA9, 0xFF),
            accent_hover: mix(rgb(0xB7, 0xA9, 0xFF), base, 90),
            accent_pressed: mix(rgb(0xB7, 0xA9, 0xFF), base, 80),
            accent_text: rgb(0x1B, 0x16, 0x40),
            selection: rgb(0x36, 0x36, 0x36),
        }
    }

    /// High contrast: the theme's own colors. `sys` is `GetSysColor`.
    pub fn high_contrast(sys: &dyn Fn(i32) -> Color) -> Palette {
        const COLOR_WINDOW: i32 = 5;
        const COLOR_WINDOWTEXT: i32 = 8;
        const COLOR_HIGHLIGHT: i32 = 13;
        const COLOR_HIGHLIGHTTEXT: i32 = 14;
        const COLOR_BTNFACE: i32 = 15;
        const COLOR_GRAYTEXT: i32 = 17;
        let (window, text) = (sys(COLOR_WINDOW), sys(COLOR_WINDOWTEXT));
        Palette {
            mode: Mode::HighContrast,
            base: window,
            card: window,
            stroke: text,
            control: sys(COLOR_BTNFACE),
            control_hover: sys(COLOR_BTNFACE),
            control_pressed: sys(COLOR_BTNFACE),
            control_stroke: text,
            control_bottom: text,
            field_focused: window,
            text,
            text2: text,
            disabled: sys(COLOR_GRAYTEXT),
            accent: sys(COLOR_HIGHLIGHT),
            accent_hover: sys(COLOR_HIGHLIGHT),
            accent_pressed: sys(COLOR_HIGHLIGHT),
            accent_text: sys(COLOR_HIGHLIGHTTEXT),
            selection: sys(COLOR_HIGHLIGHT),
        }
    }

    pub fn custom(&self) -> bool {
        self.mode != Mode::HighContrast
    }

    pub fn dark_mode(&self) -> bool {
        self.mode == Mode::Dark
    }
}

/// The kinds of information bar: the next-step note, a warning, or a message about something that went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bar {
    Info,
    Warning,
    Error,
}

/// The background and the icon color of an information bar.
pub fn bar_colors(bar: Bar, p: &Palette) -> (Color, Color) {
    match (p.mode, bar) {
        (Mode::HighContrast, _) => (p.base, p.text),
        (_, Bar::Info) => (p.card, p.accent),
        (Mode::Light, Bar::Warning) => (rgb(0xFF, 0xF4, 0xCE), rgb(0x9D, 0x5D, 0x00)),
        (Mode::Light, Bar::Error) => (rgb(0xFD, 0xE7, 0xE9), rgb(0xC4, 0x2B, 0x1C)),
        (Mode::Dark, Bar::Warning) => (rgb(0x43, 0x35, 0x19), rgb(0xFC, 0xE1, 0x00)),
        (Mode::Dark, Bar::Error) => (rgb(0x44, 0x27, 0x26), rgb(0xFF, 0x99, 0xA4)),
    }
}

/// The glyph of an information bar (Segoe Fluent Icons): info, warning, error.
pub fn bar_glyph(bar: Bar) -> char {
    match bar {
        Bar::Info => '\u{E946}',
        Bar::Warning => '\u{E7BA}',
        Bar::Error => '\u{E783}',
    }
}

/// The status glyph of a tone (Segoe Fluent Icons, the same code points in Segoe MDL2 Assets). Decorative: the
/// headline next to it always says the state in words.
pub fn tone_glyph(tone: Tone) -> char {
    match tone {
        Tone::Waiting => '\u{E823}',    // clock
        Tone::Closed => '\u{E711}',     // cancel
        Tone::YourMove => '\u{E930}',   // check mark in a circle
        Tone::Warning => '\u{E7BA}',    // warning
        Tone::Running => '\u{E785}',    // unlocked lock
        Tone::Ended => '\u{E930}',      // check mark in a circle
        Tone::Alert => '\u{E783}',      // error
        Tone::Technician => '\u{E7EF}', // admin
    }
}

/// The circle behind a status glyph and the glyph's own color. The lights are the brand kit's: gray waiting or
/// closed, amber when the user's answer is needed, rights are raised, or something needs attention, green ended,
/// red alert only, sky a technician. Violet is the brand and never a status.
pub fn tone_colors(tone: Tone, p: &Palette) -> (Color, Color) {
    let dark = match p.mode {
        Mode::HighContrast => return (p.base, p.text),
        Mode::Dark => true,
        Mode::Light => false,
    };
    match (tone, dark) {
        (Tone::Waiting | Tone::Closed, false) => (rgb(0xE6, 0xE8, 0xEE), rgb(0x4A, 0x54, 0x68)),
        (Tone::Waiting | Tone::Closed, true) => (rgb(0x3A, 0x3D, 0x46), rgb(0xC9, 0xD0, 0xDE)),
        (Tone::YourMove | Tone::Warning | Tone::Running, false) => (rgb(0xFF, 0xF1, 0xCC), rgb(0x8A, 0x5A, 0x00)),
        (Tone::YourMove | Tone::Warning | Tone::Running, true) => (rgb(0x4A, 0x3B, 0x12), rgb(0xFF, 0xC8, 0x3D)),
        (Tone::Ended, false) => (rgb(0xDB, 0xF5, 0xE6), rgb(0x0E, 0x6B, 0x3A)),
        (Tone::Ended, true) => (rgb(0x17, 0x3D, 0x2A), rgb(0x2F, 0xD2, 0x7A)),
        (Tone::Alert, false) => (rgb(0xFF, 0xE1, 0xE1), rgb(0xB4, 0x23, 0x18)),
        (Tone::Alert, true) => (rgb(0x4A, 0x1F, 0x1F), rgb(0xFF, 0x8A, 0x8A)),
        (Tone::Technician, false) => (rgb(0xDF, 0xF3, 0xFF), rgb(0x07, 0x59, 0x85)),
        (Tone::Technician, true) => (rgb(0x13, 0x34, 0x47), rgb(0x5C, 0xC8, 0xFF)),
    }
}

/// What Windows is set to: high contrast, and the app mode (light or dark).
#[cfg(windows)]
pub fn current() -> Palette {
    use windows_sys::Win32::Graphics::Gdi::GetSysColor;
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    use windows_sys::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
    use windows_sys::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETHIGHCONTRAST};

    // SAFETY: the struct is zeroed and sized; the call fills it.
    let high_contrast = unsafe {
        let mut hc: HIGHCONTRASTW = std::mem::zeroed();
        hc.cbSize = std::mem::size_of::<HIGHCONTRASTW>() as u32;
        SystemParametersInfoW(SPI_GETHIGHCONTRAST, hc.cbSize, &mut hc as *mut _ as *mut _, 0) != 0
            && hc.dwFlags & HCF_HIGHCONTRASTON != 0
    };
    if high_contrast {
        // SAFETY: GetSysColor takes any index and returns a color.
        return Palette::high_contrast(&|i| unsafe { GetSysColor(i as _) });
    }
    let personalize = crate::wnd::wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let light_name = crate::wnd::wide("AppsUseLightTheme");
    let mut light: u32 = 1;
    let mut size = 4u32;
    // SAFETY: the value is read into a sized local; names are NUL-terminated and outlive the call.
    let read = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            personalize.as_ptr(),
            light_name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            &mut light as *mut u32 as *mut _,
            &mut size,
        )
    };
    let dark = read == 0 && light == 0;
    // A preview build can show the other theme without changing Windows (`ITKJ_PREVIEW_THEME=dark` or `light`).
    #[cfg(feature = "preview")]
    let dark = match std::env::var("ITKJ_PREVIEW_THEME").as_deref() {
        Ok("dark") => true,
        Ok("light") => false,
        _ => dark,
    };
    if dark {
        Palette::dark()
    } else {
        Palette::light()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colors_are_gdi_colors_and_mix() {
        assert_eq!(rgb(0x12, 0x34, 0x56), 0x0056_3412);
        assert_eq!(mix(rgb(255, 255, 255), rgb(0, 0, 0), 100), rgb(255, 255, 255));
        assert_eq!(mix(rgb(255, 255, 255), rgb(0, 0, 0), 0), rgb(0, 0, 0));
        assert_eq!(mix(rgb(200, 100, 0), rgb(0, 100, 200), 50), rgb(100, 100, 100));
    }

    #[test]
    fn the_accent_is_the_brand_violet_and_never_a_status() {
        assert_eq!(Palette::light().accent, rgb(0x6B, 0x4E, 0xFF));
        let tones = [
            Tone::Waiting,
            Tone::Closed,
            Tone::YourMove,
            Tone::Warning,
            Tone::Running,
            Tone::Ended,
            Tone::Alert,
            Tone::Technician,
        ];
        for p in [Palette::light(), Palette::dark()] {
            for t in tones {
                let (fill, glyph) = tone_colors(t, &p);
                assert!(fill != p.accent && glyph != p.accent, "{t:?}");
            }
        }
        // The user's next step is amber, the brand's "needs attention".
        assert_eq!(
            tone_colors(Tone::YourMove, &Palette::light()),
            tone_colors(Tone::Running, &Palette::light())
        );
    }

    #[test]
    fn high_contrast_uses_only_theme_colors() {
        let sys = |i: i32| i as u32 * 0x01_0101;
        let p = Palette::high_contrast(&sys);
        assert!(!p.custom());
        assert_eq!((p.base, p.text, p.accent), (sys(5), sys(8), sys(13)));
        for tone in [Tone::Waiting, Tone::Running, Tone::Alert, Tone::Technician] {
            assert_eq!(tone_colors(tone, &p), (p.base, p.text));
        }
        assert_eq!(bar_colors(Bar::Error, &p), (p.base, p.text));
    }

    #[test]
    fn red_is_only_for_alerts() {
        let tones = [
            Tone::Waiting,
            Tone::Closed,
            Tone::YourMove,
            Tone::Warning,
            Tone::Running,
            Tone::Ended,
            Tone::Technician,
        ];
        for p in [Palette::light(), Palette::dark()] {
            let (_, alert) = tone_colors(Tone::Alert, &p);
            for t in tones {
                assert_ne!(tone_colors(t, &p).1, alert, "{t:?}");
            }
        }
        // Every tone has a glyph; the next step and the end differ only by color, never alone: the words differ.
        assert_eq!(tone_glyph(Tone::Running), '\u{E785}');
    }
}
