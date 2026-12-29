//! Authenticator tab image handling: QR decoding and custom logos.
//!
//! Both run entirely locally in Rust, on bytes the frontend uploads as
//! base64 (the frontend never reads vault files, and for QR codes the
//! secret inside the image never reaches the frontend at all — only
//! issuer/account preview metadata comes back, and the parsed config
//! is held pending in [`crate::VaultService`] until confirmed).
//!
//! - QR: `rqrr` (maintained pure-Rust decoder) over a grayscale buffer
//!   from the `image` crate, restricted to PNG/JPEG/WebP. Size,
//!   dimension, and allocation limits are enforced before and during
//!   decode, the image bytes are zeroized after use and never stored,
//!   and the decoded text must parse as exactly one `otpauth://totp/`
//!   URI through the vault core's existing validation.
//! - Custom logo: raster only. SVG is rejected outright (an uploaded
//!   SVG could carry script; sanitizing it correctly is a losing
//!   game), PNG/JPEG/WebP uploads are fully decoded, shrunk to at most
//!   256x256, and re-encoded as PNG. Only that re-encoded PNG is
//!   stored (base64, inside the encrypted vault) and rendered, so
//!   metadata, trailing payloads, and decoder quirks in the original
//!   file cannot survive into the vault or the DOM.

use std::io::Cursor;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use image::{ImageFormat, ImageReader, Limits};
use samrev_vault_core::{parse_totp_input, TotpConfig, MAX_CUSTOM_LOGO_BASE64_LEN};
use zeroize::Zeroizing;

/// Largest QR image accepted, decoded bytes (4 MiB). A screenshot of a
/// QR code is far smaller; this only stops abuse.
pub const MAX_QR_IMAGE_BYTES: usize = 4 * 1024 * 1024;
/// Largest custom-logo upload accepted, decoded bytes (2 MiB).
pub const MAX_LOGO_IMAGE_BYTES: usize = 2 * 1024 * 1024;
/// QR images may be large screenshots, but not decompression bombs.
const MAX_QR_DIMENSION: u32 = 4096;
/// Logos are small tiles; anything bigger is shrunk, but the source
/// itself is capped so decode stays cheap.
const MAX_LOGO_DIMENSION: u32 = 1024;
/// Stored logos fit in this box (the card tile renders at ~32-38px).
const LOGO_STORE_DIMENSION: u32 = 256;

/// Decode a base64 upload with a hard size cap. The cap is checked on
/// the encoded length first, so an oversized payload is rejected
/// before allocating the decoded buffer.
fn decode_base64_capped(
    input: &str,
    max_bytes: usize,
    what: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let trimmed = input.trim();
    // base64 expands 3 bytes to 4 chars; allow padding slack.
    if trimmed.len() > (max_bytes / 3 + 2) * 4 {
        return Err(format!("{what} is too large."));
    }
    let bytes = BASE64
        .decode(trimmed)
        .map_err(|_| format!("{what} could not be read. Try choosing the file again."))?;
    if bytes.len() > max_bytes {
        return Err(format!("{what} is too large."));
    }
    if bytes.is_empty() {
        return Err(format!("{what} is empty."));
    }
    Ok(Zeroizing::new(bytes))
}

/// Decode PNG/JPEG/WebP bytes into an image with dimension and
/// allocation limits. The format is sniffed from magic bytes (the
/// file name and any frontend-supplied type are never trusted), and
/// anything else — including SVG, GIF, and BMP — is rejected.
fn decode_raster(
    bytes: &[u8],
    max_dimension: u32,
    what: &str,
) -> Result<image::DynamicImage, String> {
    let format = image::guess_format(bytes)
        .map_err(|_| format!("{what} must be a PNG, JPEG, or WebP image."))?;
    if !matches!(
        format,
        ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP
    ) {
        return Err(format!("{what} must be a PNG, JPEG, or WebP image."));
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(max_dimension);
    limits.max_image_height = Some(max_dimension);
    // Generous for a capped-dimension image, far below a bomb.
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    let img = reader
        .decode()
        .map_err(|_| format!("{what} could not be decoded. It may be damaged or too large."))?;
    if img.width() > max_dimension || img.height() > max_dimension {
        return Err(format!("{what} is too large."));
    }
    Ok(img)
}

/// Decode an uploaded QR image (base64) into a validated TOTP config.
/// The image is discarded; the returned config carries the secret and
/// must stay in Rust (the service holds it pending until the user
/// confirms issuer/account, then stores it in the encrypted vault).
///
/// Exactly one distinct `otpauth://totp/` code must be present: no QR
/// code, a non-otpauth QR code (a URL, Wi-Fi code, HOTP, ...), and
/// several different otpauth codes are all clear errors, and no error
/// ever echoes decoded content.
pub fn decode_qr_image(image_base64: &str) -> Result<TotpConfig, String> {
    let bytes = decode_base64_capped(image_base64, MAX_QR_IMAGE_BYTES, "QR image")?;
    let img = decode_raster(&bytes, MAX_QR_DIMENSION, "QR image")?;
    let gray = img.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(gray);
    let grids = prepared.detect_grids();
    if grids.is_empty() {
        return Err(
            "No QR code was found in that image. Try a clearer, larger screenshot.".to_string(),
        );
    }
    let mut found: Option<TotpConfig> = None;
    for grid in &grids {
        let Ok((_meta, content)) = grid.decode() else {
            continue;
        };
        let content = Zeroizing::new(content);
        if !content
            .trim()
            .to_ascii_lowercase()
            .starts_with("otpauth://")
        {
            continue;
        }
        // Core validation: totp only, SHA1/256/512, 6/8 digits, sane
        // period, real base32 secret. Errors are secret-free.
        let config =
            parse_totp_input(&content).map_err(|e| e.to_string().replace("invalid input: ", ""))?;
        match &found {
            None => found = Some(config),
            Some(existing) if existing.secret == config.secret => {}
            Some(_) => {
                return Err(
                    "That image contains more than one authenticator QR code. Upload one code at a time."
                        .to_string(),
                );
            }
        }
    }
    found.ok_or_else(|| {
        "That QR code is not an authenticator (otpauth) code. Use the QR code from the site's two-factor setup."
            .to_string()
    })
}

/// Validate and normalize an uploaded custom logo (base64) into the
/// stored form: base64 PNG, at most 256x256 and within the core's
/// size cap. Raster only — SVG is rejected by the format sniff, and
/// re-encoding means only pixels survive.
pub fn normalize_custom_logo(image_base64: &str) -> Result<String, String> {
    let bytes = decode_base64_capped(image_base64, MAX_LOGO_IMAGE_BYTES, "Logo image")?;
    let img = decode_raster(&bytes, MAX_LOGO_DIMENSION, "Logo image")?;
    // Preserve transparency for PNG/WebP logos; JPEG has none.
    let mut candidate = img.thumbnail(LOGO_STORE_DIMENSION, LOGO_STORE_DIMENSION);
    loop {
        let mut png = Vec::new();
        candidate
            .write_to(&mut Cursor::new(&mut png), ImageFormat::Png)
            .map_err(|_| "Logo image could not be processed.".to_string())?;
        let encoded = BASE64.encode(&png);
        if encoded.len() <= MAX_CUSTOM_LOGO_BASE64_LEN {
            return Ok(encoded);
        }
        // Noisy photo logos can exceed the cap even at 256px; shrink
        // once more before giving up.
        if candidate.width() <= 128 && candidate.height() <= 128 {
            return Err("Logo image is too detailed to store. Try a simpler, smaller logo.".into());
        }
        candidate = candidate.thumbnail(128, 128);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_cap_and_garbage_are_rejected() {
        assert!(decode_base64_capped("!!!not base64!!!", 1024, "QR image").is_err());
        assert!(decode_base64_capped("", 1024, "QR image").is_err());
        let big = BASE64.encode(vec![0u8; 2048]);
        let err = decode_base64_capped(&big, 1024, "QR image").unwrap_err();
        assert!(err.contains("too large"), "{err}");
    }

    #[test]
    fn svg_and_other_formats_are_rejected_for_logos() {
        // An SVG with a script payload: rejected by format sniffing,
        // never sanitized-and-kept.
        let svg =
            BASE64.encode(br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>"#);
        let err = normalize_custom_logo(&svg).unwrap_err();
        assert!(err.contains("PNG, JPEG, or WebP"), "{err}");
        // GIF magic is likewise not an accepted raster here.
        let gif = BASE64.encode(b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;");
        assert!(normalize_custom_logo(&gif).is_err());
        assert!(decode_qr_image(&svg).is_err());
    }

    #[test]
    fn logo_is_reencoded_as_capped_png() {
        // A 512x512 solid PNG shrinks to <=256 and stays PNG.
        let img = image::DynamicImage::new_rgba8(512, 512);
        let mut png = Vec::new();
        img.write_to(&mut Cursor::new(&mut png), ImageFormat::Png)
            .unwrap();
        let stored = normalize_custom_logo(&BASE64.encode(&png)).unwrap();
        assert!(stored.starts_with("iVBORw0KGgo"));
        assert!(stored.len() <= MAX_CUSTOM_LOGO_BASE64_LEN);
        let decoded = image::load_from_memory(&BASE64.decode(&stored).unwrap()).unwrap();
        assert!(decoded.width() <= 256 && decoded.height() <= 256);
    }
}
