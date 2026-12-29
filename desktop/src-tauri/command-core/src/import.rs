//! Import parsers: Bitwarden JSON (logins incl. TOTP, secure notes,
//! cards, identities), Chrome CSV and generic CSV (logins only).
//!
//! Everything here is pure text parsing (no vault access): the service
//! layer dedupes candidates against the vault and adds them. Error
//! strings carry row/item numbers and reasons only — never titles,
//! usernames, or passwords from the file.

use std::collections::HashMap;

use samrev_vault_core::{parse_totp_input, ItemType, TotpConfig};
use zeroize::Zeroize;

/// Category given to imported items when the source has no folder name
/// (Chrome/generic CSV always; Bitwarden when the folder is unknown).
pub const IMPORTED_CATEGORY: &str = "Imported";

/// One importable item parsed from a file. Secret fields are wiped if
/// the candidate is dropped as a duplicate (see service layer).
pub struct Candidate {
    pub item_type: ItemType,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub category: String,
    pub favorite: bool,
    pub totp: Option<TotpConfig>,
    pub note_body: String,
    pub cardholder: String,
    pub card_number: String,
    pub expiry: String,
    pub cvv: String,
    pub full_name: String,
    pub email: String,
    pub phone: String,
    pub address: String,
    pub city: String,
    pub postal_code: String,
    pub country: String,
}

impl Default for Candidate {
    fn default() -> Self {
        Self {
            item_type: ItemType::Login,
            title: String::new(),
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            category: String::new(),
            favorite: false,
            totp: None,
            note_body: String::new(),
            cardholder: String::new(),
            card_number: String::new(),
            expiry: String::new(),
            cvv: String::new(),
            full_name: String::new(),
            email: String::new(),
            phone: String::new(),
            address: String::new(),
            city: String::new(),
            postal_code: String::new(),
            country: String::new(),
        }
    }
}

impl Candidate {
    pub fn wipe(&mut self) {
        self.password.zeroize();
        self.note_body.zeroize();
        self.card_number.zeroize();
        self.cvv.zeroize();
        if let Some(totp) = &mut self.totp {
            totp.secret.zeroize();
        }
        self.totp = None;
    }
}

#[derive(Default)]
pub struct ParsedImport {
    pub candidates: Vec<Candidate>,
    /// Rows skipped without being failures (e.g. unsupported Bitwarden
    /// item types). Duplicates are counted by the service layer.
    pub skipped: usize,
    /// Rows that could not be imported (missing title or a
    /// type-required field).
    pub failed: usize,
    /// User-facing reasons for failed rows. No secrets, ever.
    pub errors: Vec<String>,
}

/// Parse `content` according to `format` ("auto" | "bitwarden" | "chrome"
/// | "generic"). `path` is only used for extension-based auto-detection.
/// A whole-file problem (unreadable JSON, missing CSV columns, encrypted
/// Bitwarden export) is an `Err`; per-row problems land in the report.
pub fn parse_import(content: &str, path: &str, format: &str) -> Result<ParsedImport, String> {
    let format = format.trim().to_lowercase();
    let kind = match format.as_str() {
        "bitwarden" => "bitwarden",
        "chrome" | "generic" => "csv",
        "auto" | "" => detect_kind(content, path),
        other => {
            return Err(format!(
                "unknown import format \"{other}\" (use auto, bitwarden, chrome, or generic)"
            ))
        }
    };
    match kind {
        "bitwarden" => parse_bitwarden(content),
        _ => parse_csv_import(content),
    }
}

fn detect_kind(content: &str, path: &str) -> &'static str {
    let lower = path.to_lowercase();
    if lower.ends_with(".json") {
        return "bitwarden";
    }
    if lower.ends_with(".csv") {
        return "csv";
    }
    // No useful extension: sniff the content.
    if content.trim_start().starts_with('{') {
        "bitwarden"
    } else {
        "csv"
    }
}

// ---------------------------------------------------------------------------
// Bitwarden JSON
// ---------------------------------------------------------------------------

fn parse_bitwarden(content: &str) -> Result<ParsedImport, String> {
    let root: serde_json::Value = serde_json::from_str(content)
        .map_err(|_| "that file is not valid Bitwarden JSON".to_string())?;
    if root.get("encrypted").and_then(|v| v.as_bool()) == Some(true) {
        return Err(
            "that Bitwarden export is encrypted; export again without encryption and import that file"
                .to_string(),
        );
    }
    let items = root
        .get("items")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "that file is not a Bitwarden export (no items list)".to_string())?;

    // folderId -> folder name, when the export carries a folders list.
    let mut folders: HashMap<String, String> = HashMap::new();
    if let Some(list) = root.get("folders").and_then(|v| v.as_array()) {
        for folder in list {
            if let (Some(id), Some(name)) = (
                folder.get("id").and_then(|v| v.as_str()),
                folder.get("name").and_then(|v| v.as_str()),
            ) {
                if !name.trim().is_empty() {
                    folders.insert(id.to_string(), name.trim().to_string());
                }
            }
        }
    }

    // String field, tolerant of Bitwarden exports that carry numbers
    // for some fields (e.g. card expMonth as 12 instead of "12").
    let str_field = |value: &serde_json::Value, key: &str| -> String {
        match value.get(key) {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    };
    let join_nonempty = |parts: Vec<String>, sep: &str| -> String {
        parts
            .into_iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(sep)
    };

    let mut out = ParsedImport::default();
    for (index, item) in items.iter().enumerate() {
        let n = index + 1;
        // Bitwarden item types: 1 = login, 2 = secure note, 3 = card,
        // 4 = identity. Anything else (e.g. SSH keys) is skipped.
        let item_type = match item.get("type").and_then(|v| v.as_u64()) {
            Some(1) => ItemType::Login,
            Some(2) => ItemType::Note,
            Some(3) => ItemType::Card,
            Some(4) => ItemType::Identity,
            _ => {
                out.skipped += 1;
                continue;
            }
        };
        let title = str_field(item, "name").trim().to_string();
        if title.is_empty() {
            out.failed += 1;
            out.errors.push(format!("Item {n}: missing title."));
            continue;
        }
        let category = item
            .get("folderId")
            .and_then(|v| v.as_str())
            .and_then(|id| folders.get(id))
            .cloned()
            .unwrap_or_else(|| IMPORTED_CATEGORY.to_string());
        let mut candidate = Candidate {
            item_type,
            title,
            notes: str_field(item, "notes"),
            category,
            favorite: item
                .get("favorite")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            ..Candidate::default()
        };
        match item_type {
            ItemType::Login => {
                let login = item
                    .get("login")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                candidate.password = str_field(&login, "password");
                if candidate.password.is_empty() {
                    out.failed += 1;
                    out.errors.push(format!("Item {n}: missing password."));
                    candidate.wipe();
                    continue;
                }
                candidate.username = str_field(&login, "username").trim().to_string();
                candidate.url = login
                    .get("uris")
                    .and_then(|v| v.as_array())
                    .and_then(|uris| {
                        uris.iter()
                            .filter_map(|u| u.get("uri").and_then(|v| v.as_str()))
                            .find(|uri| !uri.trim().is_empty())
                    })
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                // login.totp is a raw base32 secret or an otpauth://
                // URI. A broken TOTP does not block the login itself,
                // but it is reported so the user knows it was dropped.
                let totp_raw = str_field(&login, "totp");
                if !totp_raw.trim().is_empty() {
                    match parse_totp_input(totp_raw.trim()) {
                        Ok(config) => candidate.totp = Some(config),
                        Err(_) => out.errors.push(format!(
                            "Item {n}: its TOTP secret was not valid and was not imported."
                        )),
                    }
                }
            }
            ItemType::Note => {
                // The secure-note body lives in the item's notes field.
                candidate.note_body = std::mem::take(&mut candidate.notes);
            }
            ItemType::Card => {
                let card = item.get("card").cloned().unwrap_or(serde_json::Value::Null);
                candidate.cardholder = str_field(&card, "cardholderName").trim().to_string();
                // Store digits only; brand is auto-detected from the
                // prefix, so Bitwarden's brand field is not needed.
                candidate.card_number = str_field(&card, "number")
                    .chars()
                    .filter(|c| c.is_ascii_digit())
                    .collect();
                if candidate.card_number.is_empty() {
                    out.failed += 1;
                    out.errors.push(format!("Item {n}: missing card number."));
                    candidate.wipe();
                    continue;
                }
                let month = str_field(&card, "expMonth").trim().to_string();
                let year = str_field(&card, "expYear").trim().to_string();
                candidate.expiry = match (month.is_empty(), year.is_empty()) {
                    (false, false) => {
                        let month_num: u32 = month.parse().unwrap_or(0);
                        if (1..=12).contains(&month_num) {
                            format!("{month_num:02}/{year}")
                        } else {
                            format!("{month}/{year}")
                        }
                    }
                    (false, true) => month,
                    (true, false) => year,
                    (true, true) => String::new(),
                };
                candidate.cvv = str_field(&card, "code").trim().to_string();
            }
            ItemType::Identity => {
                let identity = item
                    .get("identity")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                candidate.full_name = join_nonempty(
                    vec![
                        str_field(&identity, "firstName"),
                        str_field(&identity, "middleName"),
                        str_field(&identity, "lastName"),
                    ],
                    " ",
                );
                candidate.email = str_field(&identity, "email").trim().to_string();
                candidate.phone = str_field(&identity, "phone").trim().to_string();
                // No state field in our model: keep it with the address
                // rather than dropping it.
                candidate.address = join_nonempty(
                    vec![
                        str_field(&identity, "address1"),
                        str_field(&identity, "address2"),
                        str_field(&identity, "address3"),
                        str_field(&identity, "state"),
                    ],
                    ", ",
                );
                candidate.city = str_field(&identity, "city").trim().to_string();
                candidate.postal_code = str_field(&identity, "postalCode").trim().to_string();
                candidate.country = str_field(&identity, "country").trim().to_string();
                // Fields with no home in our model are preserved as
                // labelled note lines instead of being silently lost.
                let mut extra: Vec<String> = Vec::new();
                for (label, key) in [
                    ("Company", "company"),
                    ("Username", "username"),
                    ("SSN", "ssn"),
                    ("Passport number", "passportNumber"),
                    ("License number", "licenseNumber"),
                ] {
                    let value = str_field(&identity, key);
                    if !value.trim().is_empty() {
                        extra.push(format!("{label}: {}", value.trim()));
                    }
                }
                if !extra.is_empty() {
                    if !candidate.notes.trim().is_empty() {
                        candidate.notes.push('\n');
                    }
                    candidate.notes.push_str(&extra.join("\n"));
                }
            }
        }
        out.candidates.push(candidate);
    }
    Ok(out)
}

fn missing_reason(label: &str, n: usize, title: &str, password: &str) -> String {
    match (title.is_empty(), password.is_empty()) {
        (true, true) => format!("{label} {n}: missing title and password."),
        (true, false) => format!("{label} {n}: missing title."),
        _ => format!("{label} {n}: missing password."),
    }
}

// ---------------------------------------------------------------------------
// CSV (Chrome + generic share one tolerant parser)
// ---------------------------------------------------------------------------

/// Minimal RFC 4180-style CSV reader: quoted fields may contain commas,
/// doubled quotes (`""`), and newlines; CRLF and LF endings both work; a
/// leading BOM is stripped. Hand-rolled to avoid a new dependency, with
/// unit tests below for the quoting rules.
pub fn parse_csv_records(text: &str) -> Result<Vec<Vec<String>>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    // State: at the very start of a field, inside a quoted field, or in
    // an unquoted field.
    #[derive(PartialEq)]
    enum State {
        FieldStart,
        Quoted,
        Unquoted,
        AfterQuote,
    }
    let mut state = State::FieldStart;
    let mut record_has_content = false;

    let end_field = |record: &mut Vec<String>, field: &mut String| {
        record.push(std::mem::take(field));
    };
    let end_record = |records: &mut Vec<Vec<String>>, record: &mut Vec<String>| {
        records.push(std::mem::take(record));
    };

    while let Some(c) = chars.next() {
        match state {
            State::FieldStart => match c {
                '"' => {
                    state = State::Quoted;
                    record_has_content = true;
                }
                ',' => {
                    end_field(&mut record, &mut field);
                    record_has_content = true;
                }
                '\n' => {
                    end_field(&mut record, &mut field);
                    end_record(&mut records, &mut record);
                    record_has_content = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    end_field(&mut record, &mut field);
                    end_record(&mut records, &mut record);
                    record_has_content = false;
                }
                _ => {
                    field.push(c);
                    state = State::Unquoted;
                    record_has_content = true;
                }
            },
            State::Quoted => match c {
                '"' => {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        field.push('"');
                    } else {
                        state = State::AfterQuote;
                    }
                }
                _ => field.push(c),
            },
            State::AfterQuote => match c {
                ',' => {
                    end_field(&mut record, &mut field);
                    state = State::FieldStart;
                }
                '\n' => {
                    end_field(&mut record, &mut field);
                    end_record(&mut records, &mut record);
                    state = State::FieldStart;
                    record_has_content = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    end_field(&mut record, &mut field);
                    end_record(&mut records, &mut record);
                    state = State::FieldStart;
                    record_has_content = false;
                }
                // Tolerate stray characters after a closing quote.
                _ => {
                    field.push(c);
                    state = State::Unquoted;
                }
            },
            State::Unquoted => match c {
                ',' => {
                    end_field(&mut record, &mut field);
                    state = State::FieldStart;
                }
                '\n' => {
                    end_field(&mut record, &mut field);
                    end_record(&mut records, &mut record);
                    state = State::FieldStart;
                    record_has_content = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    end_field(&mut record, &mut field);
                    end_record(&mut records, &mut record);
                    state = State::FieldStart;
                    record_has_content = false;
                }
                _ => field.push(c),
            },
        }
    }
    if state == State::Quoted {
        return Err("that CSV file has an unterminated quoted field".to_string());
    }
    if record_has_content || !record.is_empty() || !field.is_empty() {
        end_field(&mut record, &mut field);
        end_record(&mut records, &mut record);
    }
    Ok(records)
}

/// Chrome (`name,url,username,password,note`) and generic
/// (`name,url,username,password,notes`) CSV, tolerant of column order,
/// header case, and a few header aliases.
fn parse_csv_import(content: &str) -> Result<ParsedImport, String> {
    let records = parse_csv_records(content)?;
    let header = records
        .first()
        .ok_or_else(|| "that CSV file is empty".to_string())?;
    let column = |aliases: &[&str]| -> Option<usize> {
        header.iter().position(|cell| {
            let name = cell.trim().to_lowercase();
            aliases.contains(&name.as_str())
        })
    };
    let title_col = column(&["name", "title"]);
    let password_col = column(&["password", "pass"]);
    let (title_col, password_col) = match (title_col, password_col) {
        (Some(t), Some(p)) => (t, p),
        _ => {
            return Err(
                "that CSV file needs a header row with name and password columns".to_string(),
            )
        }
    };
    let url_col = column(&["url", "website", "site"]);
    let username_col = column(&["username", "user", "login", "email"]);
    let notes_col = column(&["note", "notes", "comment", "comments"]);

    let cell = |record: &[String], col: Option<usize>| -> String {
        col.and_then(|i| record.get(i)).cloned().unwrap_or_default()
    };

    let mut out = ParsedImport::default();
    for (index, record) in records.iter().skip(1).enumerate() {
        // Row numbers count the header as row 1, like a spreadsheet.
        let row = index + 2;
        if record.iter().all(|c| c.trim().is_empty()) {
            continue; // blank line, not a failure
        }
        let title = cell(record, Some(title_col)).trim().to_string();
        // Passwords are taken verbatim (spaces can be intentional).
        let password = cell(record, Some(password_col));
        if title.is_empty() || password.is_empty() {
            out.failed += 1;
            out.errors
                .push(missing_reason("Row", row, &title, &password));
            continue;
        }
        out.candidates.push(Candidate {
            title,
            username: cell(record, username_col).trim().to_string(),
            password,
            url: cell(record, url_col).trim().to_string(),
            notes: cell(record, notes_col),
            category: IMPORTED_CATEGORY.to_string(),
            ..Candidate::default()
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_quoting_rules() {
        let records = parse_csv_records(
            "name,url,username,password,note\r\n\
             \"Bank, Main\",\"https://bank.example\",\"samir\",\"p@ss,\"\"word\"\"\",\"line one\nline two\"\r\n\
             Plain,https://plain.example,user,secret,\n",
        )
        .unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[1][0], "Bank, Main");
        assert_eq!(records[1][3], "p@ss,\"word\"");
        assert_eq!(records[1][4], "line one\nline two");
        assert_eq!(records[2][0], "Plain");
        assert_eq!(records[2][4], "");
    }

    #[test]
    fn csv_bom_crlf_and_no_trailing_newline() {
        let records = parse_csv_records("\u{feff}a,b\r\n1,2").unwrap();
        assert_eq!(records, vec![vec!["a", "b"], vec!["1", "2"]]);
    }

    #[test]
    fn csv_unterminated_quote_errors() {
        assert!(parse_csv_records("a,b\n\"oops,2\n").is_err());
    }

    #[test]
    fn csv_header_order_case_and_aliases() {
        let parsed = parse_csv_import(
            "Password,NOTES,Title,Username,URL\n\
             fake-pw-1,hello,Example,samir,https://example.com\n",
        )
        .unwrap();
        assert_eq!(parsed.candidates.len(), 1);
        let c = &parsed.candidates[0];
        assert_eq!(c.title, "Example");
        assert_eq!(c.password, "fake-pw-1");
        assert_eq!(c.notes, "hello");
        assert_eq!(c.category, IMPORTED_CATEGORY);
    }

    #[test]
    fn csv_missing_columns_errors() {
        assert!(parse_csv_import("foo,bar\n1,2\n").is_err());
        assert!(parse_csv_import("").is_err());
    }
}
