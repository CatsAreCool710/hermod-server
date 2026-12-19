//! A server's branding on its web pages: its logo and accent colors.
//! The name and description are server settings
//! ([`hermod_proto::ServerSettings`]); the logo is kept in the database.
//!
//! What stays fixed: no custom CSS or HTML, nothing loaded from
//! elsewhere, and a footer saying the pages run on Hermod. Branding can
//! only pick from what keeps the pages readable: an accent color with
//! too little contrast is refused, and a logo is re-encoded so nothing
//! hidden in the file is ever served.

use std::io::Cursor;

use image::{ImageFormat, ImageReader};
use palette::Srgb;
use palette::color_difference::Wcag21RelativeContrast;

use crate::Db;

/// Largest logo file taken, in bytes.
pub const MAX_LOGO_BYTES: usize = 256 * 1024;
/// Largest logo, in pixels each way.
pub const MAX_LOGO_PIXELS: u32 = 512;
/// The least contrast an accent color has with its background: WCAG 2.2
/// AA for text.
pub const LEAST_CONTRAST: f32 = 4.5;

/// The colors an accent is shown against in each theme of the web pages
/// (`style.css`): the page background, the boxes on it, and the text on
/// buttons, whose background is the accent. Keep in step with the sheet.
const LIGHT: [(&str, &str); 3] = [
    ("#f4f6f9", "the light background"),
    ("#ffffff", "the light background of boxes"),
    ("#ffffff", "the white text on light buttons"),
];
const DARK: [(&str, &str); 3] = [
    ("#0f1216", "the dark background"),
    ("#181c22", "the dark background of boxes"),
    ("#0b1220", "the dark text on dark buttons"),
];

/// Which theme of the pages an accent color is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Light,
    Dark,
}

impl Theme {
    fn colors(self) -> &'static [(&'static str, &'static str); 3] {
        match self {
            Theme::Light => &LIGHT,
            Theme::Dark => &DARK,
        }
    }
}

fn srgb(color: &csscolorparser::Color) -> Srgb<f32> {
    Srgb::new(color.r, color.g, color.b)
}

/// An accent color typed in any CSS form (`#1d4ed8`, `rgb(29 78 216)`,
/// `royalblue`), as `#rrggbb`, if it has enough contrast with every color
/// it is shown against in `theme`. Empty is none.
pub fn accent(typed: &str, theme: Theme) -> Result<Option<String>, String> {
    let typed = typed.trim();
    if typed.is_empty() {
        return Ok(None);
    }
    let color = csscolorparser::parse(typed).map_err(|_| {
        format!(
            "{typed} is not a color. Write it as #rrggbb, such as #1d4ed8, or as a CSS color name."
        )
    })?;
    if color.a < 1.0 {
        return Err(format!(
            "{typed} is see-through. Give a color without transparency."
        ));
    }
    let accent = srgb(&color);
    for (against, what) in theme.colors() {
        let other = csscolorparser::parse(against).expect("a fixed color");
        let ratio = accent.relative_contrast(srgb(&other));
        if ratio < LEAST_CONTRAST {
            return Err(format!(
                "{typed} has {ratio:.1} to 1 contrast with {what}, and needs at least {LEAST_CONTRAST} to 1 to be readable. Choose a {} color.",
                match theme {
                    Theme::Light => "darker",
                    Theme::Dark => "lighter",
                }
            ));
        }
    }
    Ok(Some(
        color.to_css_hex().to_string()[..7].to_ascii_lowercase(),
    ))
}

/// Checks both accents of `settings`, made from what Owners typed.
pub fn check_accents(settings: &hermod_proto::ServerSettings) -> Result<(), String> {
    if let Some(c) = &settings.accent {
        accent(c, Theme::Light)?;
    }
    if let Some(c) = &settings.accent_dark {
        accent(c, Theme::Dark)?;
    }
    Ok(())
}

/// A logo ready to keep and serve: re-encoded, so it holds only pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logo {
    /// `image/png` or `image/webp`.
    pub mime: &'static str,
    pub bytes: Vec<u8>,
}

/// Checks a logo file and re-encodes it: PNG or WebP only, at most
/// [`MAX_LOGO_BYTES`] and [`MAX_LOGO_PIXELS`] each way. SVG is refused,
/// since it can carry scripts.
pub fn logo(file: &[u8]) -> Result<Logo, String> {
    if file.len() > MAX_LOGO_BYTES {
        return Err(format!(
            "The logo is {} KB; it can be at most {} KB.",
            file.len().div_ceil(1024),
            MAX_LOGO_BYTES / 1024
        ));
    }
    let reader = ImageReader::new(Cursor::new(file))
        .with_guessed_format()
        .map_err(|e| format!("The logo could not be read: {e}"))?;
    let format = match reader.format() {
        Some(f @ (ImageFormat::Png | ImageFormat::WebP)) => f,
        _ => {
            return Err(
                "The logo must be a PNG or WebP image. SVG and other kinds are not taken.".into(),
            );
        }
    };
    let (width, height) = reader
        .into_dimensions()
        .map_err(|e| format!("The logo could not be read: {e}"))?;
    if width > MAX_LOGO_PIXELS || height > MAX_LOGO_PIXELS {
        return Err(format!(
            "The logo is {width} by {height} pixels; it can be at most {MAX_LOGO_PIXELS} by {MAX_LOGO_PIXELS}."
        ));
    }
    let image = image::load_from_memory_with_format(file, format)
        .map_err(|e| format!("The logo could not be read: {e}"))?;
    let mut out = Cursor::new(Vec::new());
    image
        .write_to(&mut out, format)
        .map_err(|e| format!("The logo could not be re-encoded: {e}"))?;
    Ok(Logo {
        mime: if format == ImageFormat::Png {
            "image/png"
        } else {
            "image/webp"
        },
        bytes: out.into_inner(),
    })
}

/// The kept logo, if there is one, and when it was set (a Unix time, for
/// its address, so a new one is not shown from an old cached copy).
pub async fn stored_logo(db: &Db) -> anyhow::Result<Option<(Logo, i64)>> {
    Ok(db.brand_logo().await?.map(|(mime, bytes, changed)| {
        let mime = if mime == "image/webp" {
            "image/webp"
        } else {
            "image/png"
        };
        (Logo { mime, bytes }, changed)
    }))
}

/// Checks a logo file and keeps it in place of any before it.
pub async fn set_logo(db: &Db, file: &[u8]) -> anyhow::Result<Result<Logo, String>> {
    let logo = match logo(file) {
        Ok(logo) => logo,
        Err(e) => return Ok(Err(e)),
    };
    db.set_brand_logo(logo.mime, &logo.bytes).await?;
    Ok(Ok(logo))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(width: u32, height: u32) -> Vec<u8> {
        let image = image::RgbaImage::from_pixel(width, height, image::Rgba([29, 78, 216, 255]));
        let mut out = Cursor::new(Vec::new());
        image.write_to(&mut out, ImageFormat::Png).unwrap();
        out.into_inner()
    }

    #[test]
    fn a_logo_is_re_encoded() {
        let file = png(64, 32);
        let logo = logo(&file).unwrap();
        assert_eq!(logo.mime, "image/png");
        let back = image::load_from_memory(&logo.bytes).unwrap();
        assert_eq!((back.width(), back.height()), (64, 32));
    }

    #[test]
    fn svg_and_other_kinds_are_refused() {
        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#;
        let e = logo(svg).unwrap_err();
        assert!(e.contains("PNG or WebP"), "{e}");
        assert!(logo(b"GIF89a....").is_err());
        assert!(logo(b"").is_err());
    }

    #[test]
    fn a_logo_too_big_is_refused() {
        let e = logo(&png(513, 10)).unwrap_err();
        assert!(e.contains("513 by 10"), "{e}");
        let mut file = png(8, 8);
        file.resize(MAX_LOGO_BYTES + 1, 0);
        let e = logo(&file).unwrap_err();
        assert!(e.contains("at most 256 KB"), "{e}");
    }

    #[test]
    fn accents_with_enough_contrast_are_kept_as_hex() {
        assert_eq!(
            accent("#1D4ED8", Theme::Light).unwrap().as_deref(),
            Some("#1d4ed8")
        );
        assert_eq!(
            accent("rgb(141 180 255)", Theme::Dark).unwrap().as_deref(),
            Some("#8db4ff")
        );
        assert_eq!(accent("  ", Theme::Light).unwrap(), None);
    }

    #[test]
    fn a_low_contrast_accent_is_refused_saying_which_background() {
        let e = accent("#8db4ff", Theme::Light).unwrap_err();
        assert!(e.contains("the light background"), "{e}");
        assert!(e.contains("darker"), "{e}");
        let e = accent("#1d4ed8", Theme::Dark).unwrap_err();
        assert!(e.contains("the dark background"), "{e}");
        assert!(accent("yellow", Theme::Light).is_err());
        assert!(accent("not a color", Theme::Light).is_err());
        assert!(accent("#1d4ed880", Theme::Light).is_err());
    }
}
