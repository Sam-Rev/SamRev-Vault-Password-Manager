//! Password, passphrase, and username generation.
//!
//! All randomness comes from the OS CSPRNG (`getrandom`) with rejection
//! sampling, so there is no modulo bias. Passphrases use the EFF large
//! wordlist (7776 words, CC BY 3.0 US, Electronic Frontier Foundation;
//! see the attribution header in `eff_large_wordlist.txt`).

use std::sync::OnceLock;

use crate::error::{Result, VaultError};

// ---------------------------------------------------------------------------
// Passwords
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratorConfig {
    /// 12..=128.
    pub length: usize,
    pub include_uppercase: bool,
    pub include_lowercase: bool,
    pub include_numbers: bool,
    pub include_symbols: bool,
    /// Minimum digits guaranteed in the result. Must be 0 when
    /// `include_numbers` is false; when numbers are enabled at least one
    /// digit is always included even if this is 0.
    pub min_numbers: usize,
    /// Minimum symbols guaranteed in the result. Must be 0 when
    /// `include_symbols` is false; when symbols are enabled at least one
    /// symbol is always included even if this is 0.
    pub min_special: usize,
    pub exclude_ambiguous: bool,
}

impl Default for GeneratorConfig {
    fn default() -> Self {
        Self {
            length: 20,
            include_uppercase: true,
            include_lowercase: true,
            include_numbers: true,
            include_symbols: true,
            min_numbers: 1,
            min_special: 1,
            exclude_ambiguous: false,
        }
    }
}

const LOWER: &[u8] = b"abcdefghijkmnpqrstuvwxyz"; // no l, o when ambiguous excluded below
const LOWER_ALL: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ"; // no I, O
const UPPER_ALL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789"; // no 0, 1
const DIGITS_ALL: &[u8] = b"0123456789";
/// The exact symbol set shown in the UI.
const SYMBOLS: &[u8] = b"!@#$%^&*";

/// Validate a password generator configuration. Invalid combinations are
/// rejected with a clear message, never silently adjusted.
pub fn validate_generator_config(config: &GeneratorConfig) -> Result<()> {
    if !(12..=128).contains(&config.length) {
        return Err(VaultError::InvalidInput(
            "password length must be between 12 and 128".into(),
        ));
    }
    if !config.include_uppercase
        && !config.include_lowercase
        && !config.include_numbers
        && !config.include_symbols
    {
        return Err(VaultError::InvalidInput(
            "at least one character class must be enabled".into(),
        ));
    }
    if config.min_numbers > 0 && !config.include_numbers {
        return Err(VaultError::InvalidInput(
            "min_numbers requires numbers to be enabled".into(),
        ));
    }
    if config.min_special > 0 && !config.include_symbols {
        return Err(VaultError::InvalidInput(
            "min_special requires symbols to be enabled".into(),
        ));
    }
    // Slots reserved for the guaranteed characters: the minimums, plus one
    // of each other enabled class (numbers/symbols already count via max).
    // Saturating: a hostile/huge minimum must error, not overflow.
    let required = config
        .min_numbers
        .max(usize::from(config.include_numbers))
        .saturating_add(config.min_special.max(usize::from(config.include_symbols)))
        .saturating_add(usize::from(config.include_uppercase))
        .saturating_add(usize::from(config.include_lowercase));
    if required > config.length {
        return Err(VaultError::InvalidInput(format!(
            "minimums require {required} characters, which exceeds the password length of {}",
            config.length
        )));
    }
    Ok(())
}

/// Uniform index in `0..n` from the OS CSPRNG, via rejection sampling so
/// there is no modulo bias. Draws 1, 2, or 4 bytes depending on `n`
/// (wordlist indexing needs up to 7776).
fn random_below(n: usize) -> Result<usize> {
    debug_assert!(n > 0);
    let n = n as u64;
    // Largest multiple of n that fits in the draw space; draws at or above
    // it are rejected so every residue is equally likely.
    let (space, draw): (u64, fn() -> Result<u64>) = if n <= 256 {
        (256, || {
            let mut b = [0u8; 1];
            getrandom::fill(&mut b)
                .map_err(|_| VaultError::InvalidInput("OS RNG unavailable".into()))?;
            Ok(u64::from(b[0]))
        })
    } else if n <= 65_536 {
        (65_536, || {
            let mut b = [0u8; 2];
            getrandom::fill(&mut b)
                .map_err(|_| VaultError::InvalidInput("OS RNG unavailable".into()))?;
            Ok(u64::from(u16::from_le_bytes(b)))
        })
    } else {
        (1 << 32, || {
            let mut b = [0u8; 4];
            getrandom::fill(&mut b)
                .map_err(|_| VaultError::InvalidInput("OS RNG unavailable".into()))?;
            Ok(u64::from(u32::from_le_bytes(b)))
        })
    };
    let limit = space - (space % n);
    loop {
        let value = draw()?;
        if value < limit {
            return Ok((value % n) as usize);
        }
    }
}

fn pick(set: &[u8]) -> Result<u8> {
    Ok(set[random_below(set.len())?])
}

/// Generate a password with the OS CSPRNG. Guarantees at least
/// `min_numbers` digits, at least `min_special` symbols, and at least one
/// character from each other enabled class; the rest is filled from the
/// enabled pool, then everything is shuffled (Fisher-Yates with CSPRNG
/// indices) so guaranteed characters are not in predictable positions.
pub fn generate_password(config: &GeneratorConfig) -> Result<String> {
    validate_generator_config(config)?;
    let (lower, upper, digits) = if config.exclude_ambiguous {
        (LOWER, UPPER, DIGITS)
    } else {
        (LOWER_ALL, UPPER_ALL, DIGITS_ALL)
    };

    let mut classes: Vec<&[u8]> = Vec::new();
    if config.include_uppercase {
        classes.push(upper);
    }
    if config.include_lowercase {
        classes.push(lower);
    }
    if config.include_numbers {
        classes.push(digits);
    }
    if config.include_symbols {
        classes.push(SYMBOLS);
    }
    let pool: Vec<u8> = classes.concat();

    let mut out: Vec<u8> = Vec::with_capacity(config.length);
    if config.include_uppercase {
        out.push(pick(upper)?);
    }
    if config.include_lowercase {
        out.push(pick(lower)?);
    }
    if config.include_numbers {
        for _ in 0..config.min_numbers.max(1) {
            out.push(pick(digits)?);
        }
    }
    if config.include_symbols {
        for _ in 0..config.min_special.max(1) {
            out.push(pick(SYMBOLS)?);
        }
    }
    while out.len() < config.length {
        out.push(pick(&pool)?);
    }
    for i in (1..out.len()).rev() {
        let j = random_below(i + 1)?;
        out.swap(i, j);
    }
    String::from_utf8(out).map_err(|_| VaultError::Serialization)
}

// ---------------------------------------------------------------------------
// Passphrases (EFF large wordlist)
// ---------------------------------------------------------------------------

/// Number of words in the embedded EFF large wordlist.
pub const WORDLIST_SIZE: usize = 7776;

const EFF_WORDLIST: &str = include_str!("eff_large_wordlist.txt");

/// The embedded wordlist, parsed once. Lines starting with `#` (the
/// attribution header) and empty lines are skipped.
fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        EFF_WORDLIST
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect()
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseConfig {
    /// 3..=12.
    pub word_count: usize,
    /// One of `"-"`, `"_"`, `"."`, `" "`.
    pub separator: String,
    /// Uppercase the first letter of each word.
    pub capitalize: bool,
    /// Append one CSPRNG digit to the last word.
    pub include_number: bool,
}

impl Default for PassphraseConfig {
    fn default() -> Self {
        Self {
            word_count: 6,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct GeneratedPassphrase {
    pub value: String,
    pub entropy_bits: f64,
}

/// Entropy of a passphrase with these settings: each word is a uniform
/// pick from the 7776-word list, and the optional trailing digit is a
/// uniform pick from 10. Capitalization and the separator are
/// deterministic and add nothing.
pub fn passphrase_entropy_bits(word_count: usize, include_number: bool) -> f64 {
    word_count as f64 * (WORDLIST_SIZE as f64).log2()
        + if include_number { 10f64.log2() } else { 0.0 }
}

fn capitalize_word(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// Generate a passphrase from the EFF large wordlist with CSPRNG word
/// picks. With `include_number`, one CSPRNG digit is appended directly to
/// the last word (no separator before it).
pub fn generate_passphrase(config: &PassphraseConfig) -> Result<GeneratedPassphrase> {
    if !(3..=12).contains(&config.word_count) {
        return Err(VaultError::InvalidInput(
            "passphrase word count must be between 3 and 12".into(),
        ));
    }
    if !matches!(config.separator.as_str(), "-" | "_" | "." | " ") {
        return Err(VaultError::InvalidInput(
            "passphrase separator must be one of \"-\", \"_\", \".\", or a space".into(),
        ));
    }
    let words = wordlist();
    debug_assert_eq!(words.len(), WORDLIST_SIZE);
    let mut picked: Vec<String> = Vec::with_capacity(config.word_count);
    for _ in 0..config.word_count {
        let word = words[random_below(words.len())?];
        picked.push(if config.capitalize {
            capitalize_word(word)
        } else {
            word.to_string()
        });
    }
    if config.include_number {
        let digit = random_below(10)?;
        if let Some(last) = picked.last_mut() {
            last.push(char::from(b'0' + digit as u8));
        }
    }
    Ok(GeneratedPassphrase {
        value: picked.join(&config.separator),
        entropy_bits: passphrase_entropy_bits(config.word_count, config.include_number),
    })
}

// ---------------------------------------------------------------------------
// Usernames
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UsernameMode {
    /// Adjective + noun from the curated lists below.
    #[default]
    Word,
    /// Random lowercase letters and digits.
    Random,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernameConfig {
    pub mode: UsernameMode,
    /// Word mode: uppercase the first letter of each word.
    /// Ignored in random mode.
    pub capitalize: bool,
    /// Word mode: append a two-digit number (10..=99) directly after the
    /// noun, with no separator before it (e.g. `BraveFalcon42`,
    /// `brave-falcon42`). Ignored in random mode.
    pub include_number: bool,
    /// Word mode separator between adjective and noun: one of `"-"`,
    /// `"_"`, `"."`, `""`. Ignored in random mode.
    pub separator: String,
    /// Random mode length, 8..=32. Ignored in word mode.
    pub length: usize,
}

impl Default for UsernameConfig {
    fn default() -> Self {
        Self {
            mode: UsernameMode::Word,
            capitalize: true,
            include_number: true,
            separator: "-".to_string(),
            length: 16,
        }
    }
}

/// Curated username adjectives: lowercase ASCII letters only.
const USERNAME_ADJECTIVES: &[&str] = &[
    "brave", "calm", "clever", "swift", "bright", "bold", "gentle", "happy", "lucky", "merry",
    "noble", "proud", "quick", "silent", "steady", "sunny", "vivid", "witty", "amber", "azure",
    "coral", "crimson", "golden", "ivory", "jade", "lunar", "solar", "stellar", "cosmic", "misty",
    "snowy", "windy", "rainy", "frosty", "fiery", "leafy", "rocky", "sandy", "silky", "velvet",
    "crystal", "emerald", "ruby", "sapphire", "topaz", "pearl", "copper", "silver", "bronze",
    "iron", "jolly", "kind", "wise", "free", "wild", "pure", "true", "keen", "warm", "cool",
    "fresh", "grand", "royal", "magic", "serene",
];

/// Curated username nouns: lowercase ASCII letters only.
const USERNAME_NOUNS: &[&str] = &[
    "falcon", "tiger", "wolf", "eagle", "lion", "bear", "fox", "owl", "hawk", "lynx", "otter",
    "panda", "koala", "zebra", "horse", "deer", "rabbit", "turtle", "dolphin", "whale", "shark",
    "cobra", "viper", "dragon", "phoenix", "griffin", "unicorn", "wizard", "knight", "pirate",
    "sailor", "hunter", "ranger", "archer", "smith", "baker", "farmer", "fisher", "miner", "mason",
    "pilot", "captain", "voyager", "wanderer", "nomad", "guardian", "sentinel", "warrior",
    "scholar", "artist", "poet", "singer", "dancer", "runner", "climber", "swimmer", "explorer",
    "inventor", "builder", "keeper", "comet", "meteor", "nebula", "orbit", "summit",
];

/// Generate a username.
///
/// Word mode joins an adjective and a noun with `separator`, capitalizing
/// each word when `capitalize` is set; `include_number` appends a
/// two-digit number (10..=99) directly after the noun with no separator
/// before it. Random mode produces `length` characters of lowercase
/// letters and digits starting with a letter, and ignores `capitalize`,
/// `include_number`, and `separator` (just as word mode ignores
/// `length`).
pub fn generate_username(config: &UsernameConfig) -> Result<String> {
    match config.mode {
        UsernameMode::Word => {
            if !matches!(config.separator.as_str(), "-" | "_" | "." | "") {
                return Err(VaultError::InvalidInput(
                    "username separator must be one of \"-\", \"_\", \".\", or empty".into(),
                ));
            }
            let adjective = USERNAME_ADJECTIVES[random_below(USERNAME_ADJECTIVES.len())?];
            let noun = USERNAME_NOUNS[random_below(USERNAME_NOUNS.len())?];
            let (adjective, noun) = if config.capitalize {
                (capitalize_word(adjective), capitalize_word(noun))
            } else {
                (adjective.to_string(), noun.to_string())
            };
            let mut username = format!("{adjective}{}{noun}", config.separator);
            if config.include_number {
                let number = 10 + random_below(90)?;
                username.push_str(&number.to_string());
            }
            Ok(username)
        }
        UsernameMode::Random => {
            if !(8..=32).contains(&config.length) {
                return Err(VaultError::InvalidInput(
                    "username length must be between 8 and 32".into(),
                ));
            }
            const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
            const LETTERS_AND_DIGITS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
            let mut out: Vec<u8> = Vec::with_capacity(config.length);
            out.push(pick(LETTERS)?);
            while out.len() < config.length {
                out.push(pick(LETTERS_AND_DIGITS)?);
            }
            String::from_utf8(out).map_err(|_| VaultError::Serialization)
        }
    }
}

// ---------------------------------------------------------------------------
// Strength estimate
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Strength {
    /// 0..=100, rough estimate only.
    pub score: u8,
    pub label: &'static str,
}

/// Simple strength estimate: pool-size entropy with penalties for repeats,
/// sequences, and very common patterns. A guide for the UI meter, not a
/// security guarantee.
pub fn estimate_strength(password: &str) -> Strength {
    if password.is_empty() {
        return Strength {
            score: 0,
            label: "empty",
        };
    }
    let mut pool = 0f64;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26.0;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26.0;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        pool += 10.0;
    }
    if password.chars().any(|c| !c.is_ascii_alphanumeric()) {
        pool += 32.0;
    }
    if pool == 0.0 {
        pool = 26.0;
    }
    let mut bits = password.chars().count() as f64 * pool.log2();

    let lower = password.to_lowercase();
    for common in ["password", "123456", "qwerty", "letmein", "admin", "samrev"] {
        if lower.contains(common) {
            bits -= 30.0;
        }
    }
    // Repeated-character penalty.
    let chars: Vec<char> = password.chars().collect();
    let repeats = chars.windows(2).filter(|w| w[0] == w[1]).count();
    bits -= repeats as f64 * 2.0;

    let score = ((bits / 110.0) * 100.0).clamp(0.0, 100.0) as u8;
    let label = match score {
        0..=24 => "weak",
        25..=49 => "fair",
        50..=74 => "good",
        _ => "excellent",
    };
    Strength { score, label }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn eff_wordlist_has_7776_unique_words() {
        let words = wordlist();
        assert_eq!(words.len(), WORDLIST_SIZE);
        let unique: HashSet<&&str> = words.iter().collect();
        assert_eq!(unique.len(), WORDLIST_SIZE);
        assert!(words
            .iter()
            .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')));
    }

    #[test]
    fn username_word_lists_are_curated() {
        for list in [USERNAME_ADJECTIVES, USERNAME_NOUNS] {
            assert!(list.len() >= 48, "list has {} entries", list.len());
            let unique: HashSet<&&str> = list.iter().collect();
            assert_eq!(unique.len(), list.len(), "duplicates in username list");
            assert!(list
                .iter()
                .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase())));
        }
    }

    #[test]
    fn random_below_covers_wordlist_range() {
        for _ in 0..200 {
            assert!(random_below(WORDLIST_SIZE).unwrap() < WORDLIST_SIZE);
        }
        assert_eq!(random_below(1).unwrap(), 0);
    }
}
