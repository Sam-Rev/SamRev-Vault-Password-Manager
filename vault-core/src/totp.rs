//! TOTP (RFC 6238) for login items: parsing, validation, code generation.
//!
//! No hand-rolled cryptography: HMAC comes from the RustCrypto `hmac`
//! crate over `sha1` / `sha2` (SHA-256, SHA-512), and base32 decoding
//! from the established `data-encoding` crate. The only arithmetic here
//! is the RFC 4226 dynamic truncation and the time-step counter, which
//! are part of the TOTP specification itself, not cryptography.
//!
//! A [`TotpConfig`] (including the secret) lives only inside the
//! encrypted vault payload. Nothing in this module logs, and error
//! messages never echo the secret back.

use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, VaultError};

/// Hash algorithm for the HMAC inside TOTP. SHA1 is the near-universal
/// default (and what most otpauth URIs imply when they omit it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TotpAlgorithm {
    #[serde(rename = "SHA1")]
    #[default]
    Sha1,
    #[serde(rename = "SHA256")]
    Sha256,
    #[serde(rename = "SHA512")]
    Sha512,
}

impl TotpAlgorithm {
    /// Wire value (`"SHA1"`, `"SHA256"`, `"SHA512"`), as in otpauth URIs
    /// and DTOs. Never carries secret material.
    pub fn as_str(&self) -> &'static str {
        match self {
            TotpAlgorithm::Sha1 => "SHA1",
            TotpAlgorithm::Sha256 => "SHA256",
            TotpAlgorithm::Sha512 => "SHA512",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(VaultError::InvalidInput(
                "TOTP algorithm must be SHA1, SHA256, or SHA512".into(),
            )),
        }
    }
}

/// Stored TOTP configuration for one login item. Serialized only inside
/// the encrypted payload; DTOs expose `has_totp`, never this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfig {
    /// Normalized base32 secret: uppercase, no spaces, no padding.
    pub secret: String,
    #[serde(default)]
    pub algorithm: TotpAlgorithm,
    /// 6 or 8.
    #[serde(default = "default_digits")]
    pub digits: u8,
    /// Time step in seconds (30 unless the issuer says otherwise).
    #[serde(default = "default_period")]
    pub period: u64,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
}

fn default_digits() -> u8 {
    6
}

fn default_period() -> u64 {
    30
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            secret: String::new(),
            algorithm: TotpAlgorithm::Sha1,
            digits: default_digits(),
            period: default_period(),
            issuer: None,
            account: None,
        }
    }
}

impl TotpConfig {
    /// Zeroize the secret (and issuer/account) in place. Used by the
    /// command layer for a QR-decoded config held pending confirmation.
    pub fn wipe(&mut self) {
        self.secret.zeroize();
        if let Some(issuer) = &mut self.issuer {
            issuer.zeroize();
        }
        if let Some(account) = &mut self.account {
            account.zeroize();
        }
    }

    /// Validate shape and that the secret really decodes. Called on
    /// add/update so a broken config can never enter the vault.
    pub fn validate(&self) -> Result<()> {
        if self.digits != 6 && self.digits != 8 {
            return Err(VaultError::InvalidInput(
                "TOTP digits must be 6 or 8".into(),
            ));
        }
        if self.period == 0 || self.period > 3600 {
            return Err(VaultError::InvalidInput(
                "TOTP period must be between 1 and 3600 seconds".into(),
            ));
        }
        decode_secret(&self.secret)?;
        Ok(())
    }
}

/// One generated code plus the timing the UI needs for its countdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    /// Zero-padded to `digits`.
    pub code: String,
    pub period: u64,
    /// Seconds until this code rolls over (equals `period` exactly on a
    /// time-step boundary).
    pub seconds_remaining: u64,
    pub digits: u8,
}

/// Normalize a raw base32 secret as users paste it: spaces and hyphens
/// (common grouping) removed, uppercased, trailing `=` padding removed.
/// Returns the canonical stored form, or a clear error naming the
/// problem without echoing the input.
pub fn normalize_base32_secret(raw: &str) -> Result<String> {
    let mut normalized = String::with_capacity(raw.len());
    for c in raw.trim().chars() {
        match c {
            ' ' | '\t' | '-' => {}
            '=' => break, // padding: everything after must be padding
            _ => normalized.push(c.to_ascii_uppercase()),
        }
    }
    // Anything non-padding after the first '=' is malformed.
    if let Some(idx) = raw.find('=') {
        if !raw[idx..]
            .chars()
            .all(|c| c == '=' || c == ' ' || c == '\t')
        {
            return Err(VaultError::InvalidInput(
                "TOTP secret is not valid base32".into(),
            ));
        }
    }
    if normalized.is_empty() {
        return Err(VaultError::InvalidInput(
            "TOTP secret must not be empty".into(),
        ));
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
    {
        return Err(VaultError::InvalidInput(
            "TOTP secret is not valid base32 (letters A-Z and digits 2-7 only)".into(),
        ));
    }
    // Unpadded base32 lengths mod 8 that can encode whole bytes.
    if !matches!(normalized.len() % 8, 0 | 2 | 4 | 5 | 7) {
        return Err(VaultError::InvalidInput(
            "TOTP secret has an invalid base32 length".into(),
        ));
    }
    decode_secret(&normalized)?;
    Ok(normalized)
}

/// Decode a normalized secret to its raw bytes (zeroized on drop).
fn decode_secret(normalized: &str) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map_err(|_| VaultError::InvalidInput("TOTP secret is not valid base32".into()))?;
    if bytes.len() < 10 {
        // Under 80 bits: too weak to be a real TOTP seed, almost
        // certainly a truncated paste. Refuse rather than store it.
        return Err(VaultError::InvalidInput(
            "TOTP secret is too short (it looks truncated)".into(),
        ));
    }
    Ok(Zeroizing::new(bytes))
}

fn percent_decode(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = raw
                    .get(i + 1..i + 3)
                    .ok_or_else(|| VaultError::InvalidInput("invalid otpauth:// URI".into()))?;
                let byte = u8::from_str_radix(hex, 16)
                    .map_err(|_| VaultError::InvalidInput("invalid otpauth:// URI".into()))?;
                out.push(byte);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| VaultError::InvalidInput("invalid otpauth:// URI".into()))
}

/// Parse user input into a [`TotpConfig`]: either an `otpauth://totp/...`
/// URI (as authenticator apps and Bitwarden store it) or a raw base32
/// secret (spaces/case/padding normalized, SHA1/6 digits/30 s defaults).
pub fn parse_totp_input(input: &str) -> Result<TotpConfig> {
    let input = input.trim();
    if input.is_empty() {
        return Err(VaultError::InvalidInput(
            "TOTP secret must not be empty".into(),
        ));
    }
    let lower = input.to_ascii_lowercase();
    if lower.starts_with("otpauth://") {
        parse_otpauth_uri(input)
    } else if lower.contains("://") {
        Err(VaultError::InvalidInput(
            "TOTP input must be a base32 secret or an otpauth:// URI".into(),
        ))
    } else {
        Ok(TotpConfig {
            secret: normalize_base32_secret(input)?,
            ..TotpConfig::default()
        })
    }
}

fn parse_otpauth_uri(uri: &str) -> Result<TotpConfig> {
    // otpauth://totp/LABEL?secret=...&issuer=...&algorithm=...&digits=...&period=...
    let rest = &uri["otpauth://".len()..];
    let (kind, rest) = rest
        .split_once('/')
        .ok_or_else(|| VaultError::InvalidInput("invalid otpauth:// URI".into()))?;
    if !kind.eq_ignore_ascii_case("totp") {
        return Err(VaultError::InvalidInput(
            "only otpauth://totp/ URIs are supported (not counter-based HOTP)".into(),
        ));
    }
    let (label_raw, query) = match rest.split_once('?') {
        Some((label, query)) => (label, query),
        None => (rest, ""),
    };
    let label = percent_decode(label_raw)?;
    // Label is "Issuer:account" or just "account".
    let (label_issuer, label_account) = match label.split_once(':') {
        Some((issuer, account)) => (
            Some(issuer.trim().to_string()).filter(|s| !s.is_empty()),
            Some(account.trim().to_string()).filter(|s| !s.is_empty()),
        ),
        None => (
            None,
            Some(label.trim().to_string()).filter(|s| !s.is_empty()),
        ),
    };

    let mut secret: Option<String> = None;
    let mut issuer: Option<String> = None;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits = default_digits();
    let mut period = default_period();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| VaultError::InvalidInput("invalid otpauth:// URI".into()))?;
        let value = percent_decode(value)?;
        match key.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(value),
            "issuer" => issuer = Some(value).filter(|s| !s.trim().is_empty()),
            "algorithm" => algorithm = TotpAlgorithm::parse(&value)?,
            "digits" => {
                digits = value
                    .trim()
                    .parse::<u8>()
                    .map_err(|_| VaultError::InvalidInput("TOTP digits must be 6 or 8".into()))?;
            }
            "period" => {
                period = value.trim().parse::<u64>().map_err(|_| {
                    VaultError::InvalidInput(
                        "TOTP period must be between 1 and 3600 seconds".into(),
                    )
                })?;
            }
            // Unknown parameters (image, etc.) are ignored, as
            // authenticator apps do.
            _ => {}
        }
    }
    let secret = secret
        .ok_or_else(|| VaultError::InvalidInput("otpauth:// URI has no secret parameter".into()))?;
    let config = TotpConfig {
        secret: normalize_base32_secret(&secret)?,
        algorithm,
        digits,
        period,
        // The explicit issuer parameter wins over the label prefix.
        issuer: issuer.or(label_issuer),
        account: label_account,
    };
    config.validate()?;
    Ok(config)
}

fn hmac_digest(algorithm: TotpAlgorithm, key: &[u8], message: &[u8]) -> Vec<u8> {
    match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key size");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key size");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key size");
            mac.update(message);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

/// Generate the code for an explicit unix time (seconds). This is the
/// function the RFC 6238 Appendix B test vectors exercise.
pub fn totp_code_at(config: &TotpConfig, unix_seconds: u64) -> Result<TotpCode> {
    config.validate()?;
    let key = decode_secret(&config.secret)?;
    let counter = unix_seconds / config.period;
    let digest = Zeroizing::new(hmac_digest(config.algorithm, &key, &counter.to_be_bytes()));
    // RFC 4226 dynamic truncation.
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulus = 10u32.pow(u32::from(config.digits));
    Ok(TotpCode {
        code: format!(
            "{:0width$}",
            binary % modulus,
            width = config.digits as usize
        ),
        period: config.period,
        seconds_remaining: config.period - (unix_seconds % config.period),
        digits: config.digits,
    })
}

/// Generate the current code from the system clock.
pub fn totp_code_now(config: &TotpConfig) -> Result<TotpCode> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    totp_code_at(config, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B: 8-digit codes, period 30, seeds are the
    /// ASCII strings "12345678901234567890" (SHA1, 20 bytes), extended
    /// to 32 bytes for SHA256 and 64 bytes for SHA512.
    #[test]
    fn rfc6238_appendix_b_vectors() {
        let seeds: [(TotpAlgorithm, &[u8]); 3] = [
            (TotpAlgorithm::Sha1, b"12345678901234567890"),
            (TotpAlgorithm::Sha256, b"12345678901234567890123456789012"),
            (
                TotpAlgorithm::Sha512,
                b"1234567890123456789012345678901234567890123456789012345678901234",
            ),
        ];
        // (unix time, SHA1, SHA256, SHA512)
        let vectors: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        for (algorithm, seed) in seeds {
            let config = TotpConfig {
                secret: BASE32_NOPAD.encode(seed),
                algorithm,
                digits: 8,
                period: 30,
                issuer: None,
                account: None,
            };
            for (time, sha1, sha256, sha512) in vectors {
                let expected = match algorithm {
                    TotpAlgorithm::Sha1 => sha1,
                    TotpAlgorithm::Sha256 => sha256,
                    TotpAlgorithm::Sha512 => sha512,
                };
                let got = totp_code_at(&config, time).unwrap();
                assert_eq!(
                    got.code, expected,
                    "RFC 6238 vector: {algorithm:?} at t={time}"
                );
                assert_eq!(got.digits, 8);
                assert_eq!(got.period, 30);
            }
        }
    }

    #[test]
    fn seconds_remaining_counts_down_to_rollover() {
        let config = parse_totp_input("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(totp_code_at(&config, 0).unwrap().seconds_remaining, 30);
        assert_eq!(totp_code_at(&config, 29).unwrap().seconds_remaining, 1);
        assert_eq!(totp_code_at(&config, 30).unwrap().seconds_remaining, 30);
        assert_eq!(totp_code_at(&config, 59).unwrap().seconds_remaining, 1);
        let code = totp_code_at(&config, 59).unwrap();
        assert_eq!(code.code.len(), 6);
        assert!(code.code.bytes().all(|b| b.is_ascii_digit()));
    }

    #[test]
    fn raw_secret_normalization() {
        // Lowercase, grouped with spaces, padded: all the same secret.
        let a = parse_totp_input("jbsw y3dp ehpk 3pxp").unwrap();
        let b = parse_totp_input("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(a.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(a, b);
        assert_eq!(a.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(a.digits, 6);
        assert_eq!(a.period, 30);
        // Hyphen grouping and padding also normalize away.
        let c = parse_totp_input("JBSW-Y3DP-EHPK-3PXP====").unwrap();
        assert_eq!(c.secret, "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn raw_secret_rejections_are_clear_and_secret_free() {
        for bad in [
            "",
            "   ",
            "JBSWY3DPEHPK3PX!", // invalid character
            "JBSWY3DPEHPK3PX1", // 1 is not in the base32 alphabet
            "JBSWY3DPEHPK3PX",  // invalid length mod 8
            "JBSWY3DP",         // decodes to 5 bytes: too short
            "https://example.com/secret",
        ] {
            let err = parse_totp_input(bad).unwrap_err().to_string();
            assert!(err.contains("TOTP"), "input {bad:?} gave: {err}");
            if bad.len() > 4 {
                assert!(!err.contains(bad), "error echoes input: {err}");
            }
        }
    }

    #[test]
    fn otpauth_uri_parsing() {
        let config = parse_totp_input(
            "otpauth://totp/Example:samir%40example.com\
             ?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(config.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(config.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(config.digits, 8);
        assert_eq!(config.period, 60);
        assert_eq!(config.issuer.as_deref(), Some("Example"));
        assert_eq!(config.account.as_deref(), Some("samir@example.com"));

        // Minimal URI: defaults fill in, label issuer is used.
        let config =
            parse_totp_input("otpauth://totp/Issuer%20Name:acct?secret=jbswy3dpehpk3pxp").unwrap();
        assert_eq!(config.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(config.digits, 6);
        assert_eq!(config.period, 30);
        assert_eq!(config.issuer.as_deref(), Some("Issuer Name"));
        assert_eq!(config.account.as_deref(), Some("acct"));

        // Account-only label, no issuer anywhere.
        let config = parse_totp_input("otpauth://totp/acct?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(config.issuer, None);
        assert_eq!(config.account.as_deref(), Some("acct"));
    }

    #[test]
    fn otpauth_uri_rejections() {
        for (uri, needle) in [
            (
                "otpauth://hotp/Example:acct?secret=JBSWY3DPEHPK3PXP&counter=1",
                "HOTP",
            ),
            ("otpauth://totp/Example:acct?issuer=Example", "no secret"),
            (
                "otpauth://totp/Example:acct?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
                "SHA1, SHA256, or SHA512",
            ),
            (
                "otpauth://totp/Example:acct?secret=JBSWY3DPEHPK3PXP&digits=7",
                "digits must be 6 or 8",
            ),
            (
                "otpauth://totp/Example:acct?secret=JBSWY3DPEHPK3PXP&period=0",
                "period",
            ),
            ("otpauth://totp/Example:acct?secret=not!base32", "base32"),
        ] {
            let err = parse_totp_input(uri).unwrap_err().to_string();
            assert!(err.contains(needle), "uri {uri} gave: {err}");
        }
    }
}
