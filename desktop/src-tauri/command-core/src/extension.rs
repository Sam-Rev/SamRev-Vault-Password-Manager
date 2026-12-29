//! Phase 4 extension IPC: length-prefixed JSON over a Unix socket.
//!
//! The browser extension never holds a vault copy and never stores
//! passwords. It talks (through the native-messaging host) to this socket;
//! every request is re-validated here in Rust, against the unlocked vault
//! in the desktop process. Nothing secret is logged; this module does not
//! log at all.
//!
//! Wire protocol (identical on the Unix socket and native messaging):
//! a 4-byte little-endian length prefix followed by that many bytes of
//! UTF-8 JSON. Frames are capped at [`MAX_FRAME_BYTES`].
//!
//! Request:  `{"id": <optional string|number>, "type": "...", ...fields}`
//! Response: `{"id": <echoed or null>, "ok": true, "result": {...}}` or
//!           `{"id": ..., "ok": false, "error": {"code": "...", "message": "..."}}`
//!
//! Note: `id` is always the correlation id. `fill_item` and
//! `update_password` carry the item id in a separate `item_id` field, so
//! correlation never collides with the item being filled/updated.
//!
//! Error codes: `locked`, `host_mismatch`, `invalid_url`, `not_found`,
//! `already_exists`, `invalid_request`, `internal`
//! (`desktop_not_running` is produced by the native host only).
//!
//! Security rules enforced here, never trusting the extension:
//! - Locked vault: everything except `status` is refused with `locked`,
//!   including the `generate_*` requests.
//! - Fill/save/check/update/matches require an HTTPS page URL; plain HTTP
//!   is allowed only for `localhost` / `127.0.0.1` / `[::1]` (local dev).
//!   `search_items` is metadata-only, so it still answers on other pages
//!   but then every `matches_current_site` flag is false; filling from
//!   search results still goes through `fill_item` host re-validation.
//! - Host matching is exact host, with `www.`/bare equivalence only. No
//!   subdomain or base-domain wildcarding, in either direction.
//! - An item stored with an `http://` URL on a non-localhost host never
//!   matches an HTTPS page. A bare-host item URL (`example.com`) is
//!   treated as HTTPS.
//! - `check_login` compares passwords in Rust and never returns the
//!   stored password. The only request that returns a password is
//!   `fill_item`, after host re-validation (the frontend additionally
//!   requires an explicit popup click before asking).
//! - Phase 5: only login items ever match, fill, or appear in search
//!   results; notes/cards/identities are invisible to the extension.
//!   Match summaries carry `has_totp`, and `totp_code` returns a
//!   generated code (never the secret) under the same host
//!   re-validation and locked refusal as `fill_item`.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use samrev_vault_core::Item;

use crate::{GeneratorConfigDto, ItemInput, PassphraseConfigDto, UsernameConfigDto, VaultService};

/// Maximum frame payload: 1 MiB (matches the native-messaging limit).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Cap on items returned by `matches_for_url` / `search_items`.
const MAX_RESULTS: usize = 100;
/// Cap on simultaneous IPC connections (local same-user socket; this is
/// just a resource bound, excess connections are closed immediately).
const MAX_CONNECTIONS: usize = 32;

const MAX_USERNAME_CHARS: usize = 1024;
const MAX_PASSWORD_CHARS: usize = 4096;
const MAX_TITLE_CHARS: usize = 512;
const MAX_QUERY_CHARS: usize = 1024;
const MAX_URL_CHARS: usize = 4096;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct IpcError {
    code: &'static str,
    message: String,
}

impl IpcError {
    fn locked() -> Self {
        Self {
            code: "locked",
            message: "vault is locked".to_string(),
        }
    }
    fn host_mismatch() -> Self {
        Self {
            code: "host_mismatch",
            message: "item does not belong to this site".to_string(),
        }
    }
    fn invalid_url() -> Self {
        Self {
            code: "invalid_url",
            message: "URL is not an allowed HTTPS page (HTTP is allowed only for localhost)"
                .to_string(),
        }
    }
    fn not_found() -> Self {
        Self {
            code: "not_found",
            message: "item not found".to_string(),
        }
    }
    fn already_exists() -> Self {
        Self {
            code: "already_exists",
            message: "a login for this site and username already exists".to_string(),
        }
    }
    fn invalid_request(message: impl Into<String>) -> Self {
        Self {
            code: "invalid_request",
            message: message.into(),
        }
    }
    fn internal() -> Self {
        Self {
            code: "internal",
            message: "internal error".to_string(),
        }
    }
}

type IpcResult<T> = Result<T, IpcError>;

// ---------------------------------------------------------------------------
// URL / host parsing and matching
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Https,
    Http,
}

/// A validated page URL: scheme plus normalized host (lowercase, trailing
/// dot stripped, IP canonicalized, IPv6 without brackets).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PageUrl {
    scheme: Scheme,
    host: String,
}

/// A parsed item URL. `scheme: None` means a bare host, treated as HTTPS.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ItemUrl {
    scheme: Option<Scheme>,
    host: String,
}

fn is_local_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// Normalize a reg-name host: lowercase, one trailing dot stripped, strict
/// label rules. Non-ASCII (un-punycoded IDN) is rejected, so it can never
/// match a browser-supplied punycode host — failing closed.
fn normalize_reg_name(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    let host = lower.strip_suffix('.').unwrap_or(&lower);
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return None;
        }
    }
    // Canonicalize dotted-quad IPv4 (also rejects nothing extra: a host
    // that merely looks numeric but is not a valid IPv4 stays a reg-name
    // and simply will not match the browser-normalized form).
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Some(ip.to_string());
    }
    Some(host.to_string())
}

fn valid_port(raw: &str) -> bool {
    !raw.is_empty()
        && raw.bytes().all(|b| b.is_ascii_digit())
        && raw
            .parse::<u32>()
            .map(|p| (1..=65535).contains(&p))
            .unwrap_or(false)
}

/// Parse an authority component (`host`, `host:port`, `[::1]`, `[::1]:8080`)
/// into a normalized host. Userinfo (`@`) is rejected outright: a URL like
/// `https://example.com@evil.com` must never be read as example.com.
/// Ports are validated, then ignored for matching.
fn parse_authority(authority: &str) -> Option<String> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('%')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        // Reject zone ids and anything that is not a literal IP.
        if inside.contains('%') {
            return None;
        }
        let ip: IpAddr = inside.parse().ok()?;
        match after {
            "" => Some(ip.to_string()),
            _ => {
                let port = after.strip_prefix(':')?;
                if valid_port(port) {
                    Some(ip.to_string())
                } else {
                    None
                }
            }
        }
    } else {
        let host_part = match authority.split_once(':') {
            Some((host, port)) => {
                // A second colon means a bare IPv6 or garbage: reject.
                if port.contains(':') || !valid_port(port) {
                    return None;
                }
                host
            }
            None => authority,
        };
        normalize_reg_name(host_part)
    }
}

/// Split `scheme://rest` when a scheme is really present (the `://` comes
/// before any `/`, `?`, `#`). Returns the lowercased scheme and the rest.
fn split_scheme(url: &str) -> Option<(String, &str)> {
    let idx = url.find("://")?;
    let before = &url[..idx];
    if before.contains(['/', '?', '#']) {
        return None;
    }
    let mut chars = before.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    Some((before.to_ascii_lowercase(), &url[idx + 3..]))
}

fn authority_of(rest: &str) -> &str {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &rest[..end]
}

/// Parse and validate a page URL from the extension. HTTPS always; HTTP
/// only for localhost / 127.0.0.1 / [::1].
fn parse_page_url(url: &str) -> IpcResult<PageUrl> {
    let url = url.trim();
    if url.is_empty()
        || url.chars().count() > MAX_URL_CHARS
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(IpcError::invalid_url());
    }
    let (scheme_raw, rest) = split_scheme(url).ok_or_else(IpcError::invalid_url)?;
    let scheme = match scheme_raw.as_str() {
        "https" => Scheme::Https,
        "http" => Scheme::Http,
        _ => return Err(IpcError::invalid_url()),
    };
    let host = parse_authority(authority_of(rest)).ok_or_else(IpcError::invalid_url)?;
    if scheme == Scheme::Http && !is_local_host(&host) {
        return Err(IpcError::invalid_url());
    }
    Ok(PageUrl { scheme, host })
}

/// Parse an item URL as stored in the vault: `https://host/...`,
/// `http://host/...`, or a bare host (`example.com`, `www.example.com/login`,
/// `localhost:3000`). Anything else (other schemes, userinfo, garbage)
/// returns `None`, and such an item matches no page.
fn parse_item_url(url: &str) -> Option<ItemUrl> {
    let url = url.trim();
    if url.is_empty()
        || url.chars().count() > MAX_URL_CHARS
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    match split_scheme(url) {
        Some((scheme_raw, rest)) => {
            let scheme = match scheme_raw.as_str() {
                "https" => Scheme::Https,
                "http" => Scheme::Http,
                _ => return None,
            };
            let host = parse_authority(authority_of(rest))?;
            Some(ItemUrl {
                scheme: Some(scheme),
                host,
            })
        }
        None => {
            // Bare host form. A leading `//` (protocol-relative) or a
            // scheme-like `mailto:x` fails authority parsing and is
            // rejected, which is the safe outcome.
            let host = parse_authority(authority_of(url))?;
            Some(ItemUrl { scheme: None, host })
        }
    }
}

/// Canonical form for comparison: strip one leading `www.` label, but only
/// when what remains is a dotted name or `localhost` (so `www.com` does
/// not collapse to `com`, and `www.127.0.0.1` does not collapse to the IP).
fn canonical_host(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix("www.") {
        if rest == "localhost" || (rest.contains('.') && rest.parse::<IpAddr>().is_err()) {
            return rest;
        }
    }
    host
}

fn item_matches_page(item: &ItemUrl, page: &PageUrl) -> bool {
    // Scheme compatibility: an http:// item on a non-localhost host must
    // not match an https page. (An http page is localhost-only by
    // parse_page_url, and there bare/http/https items may match for dev.)
    if page.scheme == Scheme::Https
        && item.scheme == Some(Scheme::Http)
        && !is_local_host(&item.host)
    {
        return false;
    }
    canonical_host(&item.host) == canonical_host(&page.host)
}

/// True when the stored item URL belongs to the given page URL under the
/// Phase 4 matching rules (exact host, `www.`/bare equivalence only,
/// HTTPS page or HTTP localhost). Invalid input on either side is false.
pub fn item_url_matches_page(item_url: &str, page_url: &str) -> bool {
    let (Some(item), Ok(page)) = (parse_item_url(item_url), parse_page_url(page_url)) else {
        return false;
    };
    item_matches_page(&item, &page)
}

// ---------------------------------------------------------------------------
// Request field helpers
// ---------------------------------------------------------------------------

fn get_str<'a>(req: &'a Map<String, Value>, field: &str) -> IpcResult<&'a str> {
    req.get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| IpcError::invalid_request("missing or invalid string field"))
}

fn opt_str<'a>(req: &'a Map<String, Value>, field: &str) -> IpcResult<Option<&'a str>> {
    match req.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(IpcError::invalid_request("invalid string field")),
    }
}

fn opt_bool(req: &Map<String, Value>, field: &str, default: bool) -> IpcResult<bool> {
    match req.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(IpcError::invalid_request("invalid boolean field")),
    }
}

fn opt_usize(req: &Map<String, Value>, field: &str) -> IpcResult<Option<usize>> {
    match req.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| IpcError::invalid_request(format!("{field} must be a number")))?;
            usize::try_from(n)
                .map(Some)
                .map_err(|_| IpcError::invalid_request(format!("{field} out of range")))
        }
    }
}

fn check_len(value: &str, max_chars: usize) -> IpcResult<()> {
    if value.chars().count() > max_chars {
        Err(IpcError::invalid_request("field too long"))
    } else {
        Ok(())
    }
}

/// Username comparison key: trimmed, case-insensitive (same rule as the
/// Phase 3 import dedupe).
fn username_key(username: &str) -> String {
    username.trim().to_lowercase()
}

/// Constant-time-ish equality for the check_login password comparison.
/// (Length still leaks; the candidate is supplied by the caller anyway.)
fn secret_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn item_summary(item: &Item) -> Value {
    json!({
        "id": item.id.to_string(),
        "title": item.title,
        "username": item.username,
        "url": item.url,
        "category": item.category,
        "favorite": item.favorite,
        "has_totp": item.has_totp(),
    })
}

fn sort_items(items: &mut [&Item]) {
    items.sort_by(|a, b| {
        b.favorite
            .cmp(&a.favorite)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
}

fn active_items(service: &VaultService) -> IpcResult<Vec<&Item>> {
    service
        .unlocked()
        .map_err(|_| IpcError::locked())?
        .items()
        .map_err(|_| IpcError::internal())
}

fn find_item<'a>(items: &[&'a Item], id: &str) -> IpcResult<&'a Item> {
    items
        .iter()
        .find(|item| item.id.to_string() == id)
        .copied()
        .ok_or_else(IpcError::not_found)
}

// ---------------------------------------------------------------------------
// Request handler
// ---------------------------------------------------------------------------

/// Handle one protocol request against the vault service and return the
/// full response object. Never panics on malformed input, never logs.
pub fn handle_request(service: &mut VaultService, request: &Value) -> Value {
    let (id, result) = dispatch(service, request);
    match result {
        Ok(result) => json!({"id": id, "ok": true, "result": result}),
        Err(e) => json!({
            "id": id,
            "ok": false,
            "error": {"code": e.code, "message": e.message},
        }),
    }
}

fn dispatch(service: &mut VaultService, request: &Value) -> (Value, IpcResult<Value>) {
    let Some(req) = request.as_object() else {
        return (
            Value::Null,
            Err(IpcError::invalid_request("request must be a JSON object")),
        );
    };
    let id = match req.get("id") {
        None | Some(Value::Null) => Value::Null,
        Some(v @ (Value::String(_) | Value::Number(_))) => v.clone(),
        Some(_) => {
            return (
                Value::Null,
                Err(IpcError::invalid_request("id must be a string or number")),
            )
        }
    };
    let result = dispatch_typed(service, req);
    (id, result)
}

fn dispatch_typed(service: &mut VaultService, req: &Map<String, Value>) -> IpcResult<Value> {
    let kind = get_str(req, "type")?;
    if kind == "status" {
        let status = service.status();
        return Ok(json!({
            "running": true,
            "exists": status.exists,
            "locked": status.locked,
            "recovery_enabled": status.recovery_enabled,
        }));
    }
    // Locked refuses everything except status, before any field checks,
    // so a locked vault reveals nothing about items or URLs.
    if service.status().locked {
        return Err(IpcError::locked());
    }
    match kind {
        "matches_for_url" => matches_for_url(service, req),
        "search_items" => search_items(service, req),
        "fill_item" => fill_item(service, req),
        "totp_code" => totp_code(service, req),
        "check_login" => check_login(service, req),
        "save_login" => save_login(service, req),
        "update_password" => update_password(service, req),
        "generate_password" => generate_password(service, req),
        "generate_passphrase" => generate_passphrase(service, req),
        "generate_username" => generate_username(service, req),
        _ => Err(IpcError::invalid_request("unknown request type")),
    }
}

fn page_url_field(req: &Map<String, Value>) -> IpcResult<PageUrl> {
    parse_page_url(get_str(req, "url")?)
}

fn matches_for_url(service: &VaultService, req: &Map<String, Value>) -> IpcResult<Value> {
    let page = page_url_field(req)?;
    let items = active_items(service)?;
    let mut matched: Vec<&Item> = items
        .into_iter()
        .filter(|item| item.is_login())
        .filter(|item| {
            parse_item_url(&item.url)
                .map(|item_url| item_matches_page(&item_url, &page))
                .unwrap_or(false)
        })
        .collect();
    sort_items(&mut matched);
    matched.truncate(MAX_RESULTS);
    Ok(json!({
        "host": page.host,
        "items": matched.iter().map(|item| item_summary(item)).collect::<Vec<_>>(),
    }))
}

fn search_items(service: &VaultService, req: &Map<String, Value>) -> IpcResult<Value> {
    let query = get_str(req, "query")?;
    check_len(query, MAX_QUERY_CHARS)?;
    // Metadata-only search still answers on non-HTTPS pages; the flag is
    // simply false for everything then. Fill re-validates the host.
    let page = opt_str(req, "url")?.and_then(|url| parse_page_url(url).ok());
    let vault = service.unlocked().map_err(|_| IpcError::locked())?;
    let mut found: Vec<&Item> = vault
        .search(query)
        .map_err(|_| IpcError::internal())?
        .into_iter()
        .filter(|item| item.is_login())
        .collect();
    sort_items(&mut found);
    found.truncate(MAX_RESULTS);
    let items: Vec<Value> = found
        .iter()
        .map(|item| {
            let matches = page
                .as_ref()
                .map(|page| {
                    parse_item_url(&item.url)
                        .map(|item_url| item_matches_page(&item_url, page))
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            let mut summary = item_summary(item);
            summary["matches_current_site"] = json!(matches);
            summary
        })
        .collect();
    Ok(json!({"items": items}))
}

/// Find a login item and re-validate that it belongs to the page's
/// host — the shared gate for `fill_item` and `totp_code`. Non-login
/// items are `not_found` here: to the extension they do not exist.
fn login_for_page<'a>(items: &[&'a Item], id: &str, page: &PageUrl) -> IpcResult<&'a Item> {
    let item = find_item(items, id)?;
    if !item.is_login() {
        return Err(IpcError::not_found());
    }
    let item_url = parse_item_url(&item.url).ok_or_else(IpcError::host_mismatch)?;
    if !item_matches_page(&item_url, page) {
        return Err(IpcError::host_mismatch());
    }
    Ok(item)
}

fn fill_item(service: &VaultService, req: &Map<String, Value>) -> IpcResult<Value> {
    let page = page_url_field(req)?;
    let id = get_str(req, "item_id")?;
    let items = active_items(service)?;
    let item = login_for_page(&items, id, &page)?;
    // The one place a password leaves over IPC: explicit fill request,
    // host re-validated above. Never logged.
    Ok(json!({
        "id": item.id.to_string(),
        "username": item.username,
        "password": item.password,
    }))
}

fn totp_code(service: &VaultService, req: &Map<String, Value>) -> IpcResult<Value> {
    let page = page_url_field(req)?;
    let id = get_str(req, "item_id")?;
    // Same gate as fill: login only, host re-validated, locked already
    // refused in dispatch. Only the generated code crosses IPC.
    {
        let items = active_items(service)?;
        let item = login_for_page(&items, id, &page)?;
        if !item.has_totp() {
            return Err(IpcError::invalid_request(
                "this login has no TOTP code set up",
            ));
        }
    }
    let code = service.totp_code(id).map_err(|e| {
        if e == crate::LOCKED {
            IpcError::locked()
        } else {
            IpcError::internal()
        }
    })?;
    Ok(json!({
        "code": code.code,
        "period": code.period,
        "seconds_remaining": code.seconds_remaining,
    }))
}

fn username_password_fields(req: &Map<String, Value>) -> IpcResult<(String, Zeroizing<String>)> {
    let username = get_str(req, "username")?.trim().to_string();
    if username.is_empty() {
        return Err(IpcError::invalid_request("username is required"));
    }
    check_len(&username, MAX_USERNAME_CHARS)?;
    let password = Zeroizing::new(get_str(req, "password")?.to_string());
    if password.is_empty() {
        return Err(IpcError::invalid_request("password is required"));
    }
    check_len(&password, MAX_PASSWORD_CHARS)?;
    Ok((username, password))
}

/// Active items on this page's host with this username (case-insensitive).
fn same_site_username<'a>(items: &[&'a Item], page: &PageUrl, username: &str) -> Vec<&'a Item> {
    let key = username_key(username);
    let mut found: Vec<&Item> = items
        .iter()
        .copied()
        .filter(|item| item.is_login())
        .filter(|item| {
            username_key(&item.username) == key
                && parse_item_url(&item.url)
                    .map(|item_url| item_matches_page(&item_url, page))
                    .unwrap_or(false)
        })
        .collect();
    sort_items(&mut found);
    found
}

fn check_login(service: &VaultService, req: &Map<String, Value>) -> IpcResult<Value> {
    let page = page_url_field(req)?;
    let (username, password) = username_password_fields(req)?;
    let items = active_items(service)?;
    let candidates = same_site_username(&items, &page, &username);
    // Prefer an exact password match if duplicates somehow exist.
    if let Some(item) = candidates
        .iter()
        .find(|item| secret_eq(&item.password, &password))
    {
        return Ok(json!({
            "state": "existing_same",
            "item_id": item.id.to_string(),
            "title": item.title,
        }));
    }
    if let Some(item) = candidates.first() {
        return Ok(json!({
            "state": "existing_changed",
            "item_id": item.id.to_string(),
            "title": item.title,
        }));
    }
    Ok(json!({"state": "new", "item_id": null, "title": null}))
}

fn save_login(service: &mut VaultService, req: &Map<String, Value>) -> IpcResult<Value> {
    let page = page_url_field(req)?;
    let (username, password) = username_password_fields(req)?;
    let title = match opt_str(req, "title")? {
        Some(t) if !t.trim().is_empty() => {
            check_len(t, MAX_TITLE_CHARS)?;
            t.trim().to_string()
        }
        _ => canonical_host(&page.host).to_string(),
    };
    {
        let items = active_items(service)?;
        if !same_site_username(&items, &page, &username).is_empty() {
            return Err(IpcError::already_exists());
        }
    }
    // Store the origin only, never the full page URL: paths and query
    // strings can carry tokens and are not needed for host matching.
    let origin = if page.host.contains(':') {
        format!("https://[{}]", page.host)
    } else {
        format!("https://{}", page.host)
    };
    let meta = service
        .add_item(ItemInput {
            item_type: Some("login".to_string()),
            title,
            username,
            password: Some(password.to_string()),
            url: origin,
            ..ItemInput::default()
        })
        .map_err(|e| {
            if e == crate::LOCKED {
                IpcError::locked()
            } else {
                IpcError::internal()
            }
        })?;
    Ok(json!({"item": {
        "id": meta.id,
        "title": meta.title,
        "username": meta.username,
        "url": meta.url,
        "category": meta.category,
        "favorite": meta.favorite,
    }}))
}

fn update_password(service: &mut VaultService, req: &Map<String, Value>) -> IpcResult<Value> {
    let page = page_url_field(req)?;
    let id = get_str(req, "item_id")?.to_string();
    let password = Zeroizing::new(get_str(req, "password")?.to_string());
    if password.is_empty() {
        return Err(IpcError::invalid_request("password is required"));
    }
    check_len(&password, MAX_PASSWORD_CHARS)?;
    // Preserve every other field; go through the normal update path so
    // the old password is archived into history by the core.
    let input = {
        let items = active_items(service)?;
        let item = login_for_page(&items, &id, &page)?;
        // Preserve every other field exactly (including type and the
        // TOTP config, which an empty totp field keeps) so a password
        // update can never strip unrelated data.
        ItemInput {
            item_type: Some(item.item_type.as_str().to_string()),
            title: item.title.clone(),
            username: item.username.clone(),
            password: Some(password.to_string()),
            url: item.url.clone(),
            notes: item.notes.clone(),
            category: item.category.clone(),
            tags: item.tags.clone(),
            favorite: item.favorite,
            note_body: item.note_body.clone(),
            cardholder: item.cardholder.clone(),
            expiry: item.expiry.clone(),
            full_name: item.full_name.clone(),
            email: item.email.clone(),
            phone: item.phone.clone(),
            address: item.address.clone(),
            city: item.city.clone(),
            postal_code: item.postal_code.clone(),
            country: item.country.clone(),
            ..ItemInput::default()
        }
    };
    let meta = service.update_item(&id, input).map_err(|e| {
        if e == crate::LOCKED {
            IpcError::locked()
        } else {
            IpcError::internal()
        }
    })?;
    Ok(json!({"item": {
        "id": meta.id,
        "title": meta.title,
        "username": meta.username,
        "url": meta.url,
        "category": meta.category,
        "favorite": meta.favorite,
    }}))
}

/// Map a generator validation failure to `invalid_request`, carrying the
/// validation message (without the core error type's prefix).
fn generator_error(message: String) -> IpcError {
    let message = message
        .strip_prefix("invalid input: ")
        .unwrap_or(&message)
        .to_string();
    IpcError::invalid_request(message)
}

fn generate_password(service: &VaultService, req: &Map<String, Value>) -> IpcResult<Value> {
    let defaults = GeneratorConfigDto::default();
    let include_numbers = opt_bool(req, "include_numbers", defaults.include_numbers)?;
    let include_symbols = opt_bool(req, "include_symbols", defaults.include_symbols)?;
    // Backward compatibility: old clients send no minimums. Default each
    // minimum to 1 when its class is enabled and 0 when it is not, so an
    // old client with numbers/symbols off does not start erroring.
    let min_numbers = opt_usize(req, "min_numbers")?.unwrap_or(usize::from(include_numbers));
    let min_special = opt_usize(req, "min_special")?.unwrap_or(usize::from(include_symbols));
    let config = GeneratorConfigDto {
        length: opt_usize(req, "length")?.unwrap_or(defaults.length),
        include_uppercase: opt_bool(req, "include_uppercase", defaults.include_uppercase)?,
        include_lowercase: opt_bool(req, "include_lowercase", defaults.include_lowercase)?,
        include_numbers,
        include_symbols,
        min_numbers,
        min_special,
        exclude_ambiguous: opt_bool(req, "exclude_ambiguous", defaults.exclude_ambiguous)?,
    };
    // Length (12..=128) and every other combination rule are validated in
    // the core; invalid options are the client's error, not internal.
    let password = service.generate_password(config).map_err(generator_error)?;
    Ok(json!({"password": password}))
}

fn generate_passphrase(service: &VaultService, req: &Map<String, Value>) -> IpcResult<Value> {
    let defaults = PassphraseConfigDto::default();
    let config = PassphraseConfigDto {
        word_count: opt_usize(req, "word_count")?.unwrap_or(defaults.word_count),
        separator: opt_str(req, "separator")?
            .unwrap_or(&defaults.separator)
            .to_string(),
        capitalize: opt_bool(req, "capitalize", defaults.capitalize)?,
        include_number: opt_bool(req, "include_number", defaults.include_number)?,
    };
    let generated = service
        .generate_passphrase(config)
        .map_err(generator_error)?;
    Ok(json!({"value": generated.value, "entropy_bits": generated.entropy_bits}))
}

fn generate_username(service: &VaultService, req: &Map<String, Value>) -> IpcResult<Value> {
    let defaults = UsernameConfigDto::default();
    let config = UsernameConfigDto {
        mode: opt_str(req, "mode")?.unwrap_or(&defaults.mode).to_string(),
        capitalize: opt_bool(req, "capitalize", defaults.capitalize)?,
        include_number: opt_bool(req, "include_number", defaults.include_number)?,
        separator: opt_str(req, "separator")?
            .unwrap_or(&defaults.separator)
            .to_string(),
        length: opt_usize(req, "length")?.unwrap_or(defaults.length),
    };
    let username = service.generate_username(config).map_err(generator_error)?;
    Ok(json!({"username": username}))
}

// ---------------------------------------------------------------------------
// Framing + Unix socket server
// ---------------------------------------------------------------------------

/// Write one length-prefixed frame.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

enum FrameRead {
    /// Clean EOF at a frame boundary.
    Eof,
    Frame(Vec<u8>),
    /// Declared length over the cap; the stream cannot be resynchronized.
    Oversized,
}

fn read_frame<R: Read>(reader: &mut R) -> io::Result<FrameRead> {
    let mut header = [0u8; 4];
    let mut read = 0usize;
    while read < header.len() {
        match reader.read(&mut header[read..]) {
            Ok(0) => {
                return if read == 0 {
                    Ok(FrameRead::Eof)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "partial frame header",
                    ))
                };
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_le_bytes(header) as usize;
    if len > MAX_FRAME_BYTES {
        return Ok(FrameRead::Oversized);
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(FrameRead::Frame(payload))
}

fn error_response(id: Value, code: &str, message: &str) -> Vec<u8> {
    let value = json!({
        "id": id,
        "ok": false,
        "error": {"code": code, "message": message},
    });
    serde_json::to_vec(&value).unwrap_or_else(|_| b"{\"id\":null,\"ok\":false}".to_vec())
}

fn handle_connection(mut stream: UnixStream, service: Arc<Mutex<VaultService>>) {
    loop {
        let payload = match read_frame(&mut stream) {
            Ok(FrameRead::Eof) => return,
            Ok(FrameRead::Oversized) => {
                let _ = write_frame(
                    &mut stream,
                    &error_response(Value::Null, "invalid_request", "frame too large"),
                );
                return; // cannot resynchronize; close
            }
            Ok(FrameRead::Frame(payload)) => payload,
            Err(_) => return, // partial frame / IO error: close, never panic
        };
        let response = match serde_json::from_slice::<Value>(&payload) {
            Ok(request) => {
                // Recover from a poisoned mutex instead of refusing all
                // future IPC: vault saves are atomic in the core, and a
                // panic here would be a bug, not attacker-controlled state.
                let mut guard = match service.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let response = handle_request(&mut guard, &request);
                serde_json::to_vec(&response)
                    .unwrap_or_else(|_| error_response(Value::Null, "internal", "internal error"))
            }
            Err(_) => error_response(Value::Null, "invalid_request", "malformed JSON"),
        };
        if write_frame(&mut stream, &response).is_err() {
            return;
        }
    }
}

/// Bind the IPC socket, cleaning up a stale socket file. If something is
/// already listening on the path, returns `AlreadyExists` and leaves it
/// alone (another desktop instance is running). The socket file is
/// chmodded `0600` (same user only).
pub fn bind_ipc_socket(socket_path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)?;
            // A directory we created for the socket starts private.
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    if socket_path.exists() || socket_path.symlink_metadata().is_ok() {
        match UnixStream::connect(socket_path) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "IPC socket already in use",
                ));
            }
            Err(_) => {
                // Stale socket (or leftover file): remove and rebind.
                std::fs::remove_file(socket_path)?;
            }
        }
    }
    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Accept loop: one thread per connection, multiple requests per
/// connection. Blocks forever; run it on its own thread.
pub fn serve_ipc(listener: UnixListener, service: Arc<Mutex<VaultService>>) {
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                    continue;
                }
                let service = Arc::clone(&service);
                let active = Arc::clone(&active);
                std::thread::spawn(move || {
                    handle_connection(stream, service);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(_) => {
                // Transient accept error: brief pause, keep serving.
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

/// Bind synchronously (so the caller learns about failure immediately),
/// then serve on a background thread.
pub fn spawn_ipc_server(
    socket_path: PathBuf,
    service: Arc<Mutex<VaultService>>,
) -> io::Result<JoinHandle<()>> {
    let listener = bind_ipc_socket(&socket_path)?;
    Ok(std::thread::spawn(move || serve_ipc(listener, service)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(item: &str, page: &str) -> bool {
        item_url_matches_page(item, page)
    }

    #[test]
    fn exact_host_and_www_equivalence() {
        assert!(matches("https://example.com", "https://example.com/login"));
        assert!(matches("https://www.example.com", "https://example.com/"));
        assert!(matches("https://example.com", "https://www.example.com/"));
        assert!(matches("www.example.com", "https://example.com/"));
        assert!(matches("example.com", "https://www.example.com/"));
        // Only one www. label is stripped, on each side independently:
        // www.www.example.com canonicalizes to www.example.com, which is
        // not example.com, so it matches neither example.com nor
        // www.example.com (whose canonical form is example.com).
        assert!(!matches(
            "https://www.www.example.com",
            "https://example.com/"
        ));
        assert!(!matches(
            "https://www.www.example.com",
            "https://www.example.com/"
        ));
        assert!(matches(
            "https://www.www.example.com",
            "https://www.www.example.com/"
        ));
        // www.com does not collapse to com.
        assert!(!matches("https://www.com", "https://com/"));
    }

    #[test]
    fn subdomains_and_lookalikes_rejected() {
        // No subdomain wildcarding in either direction.
        assert!(!matches("https://example.com", "https://app.example.com/"));
        assert!(!matches("https://app.example.com", "https://example.com/"));
        assert!(!matches(
            "https://app.example.com",
            "https://other.example.com/"
        ));
        assert!(matches(
            "https://app.example.com",
            "https://www.app.example.com/"
        ));
        // Lookalikes.
        assert!(!matches(
            "https://example.com",
            "https://example.com.evil.com/"
        ));
        assert!(!matches("https://example.com", "https://evil-example.com/"));
        assert!(!matches("https://example.com", "https://examplecom.com/"));
        assert!(!matches("https://example.com", "https://example.co/"));
        assert!(!matches("example.com.evil.com", "https://example.com/"));
    }

    #[test]
    fn userinfo_and_scheme_tricks_rejected() {
        // The real host here is evil.com; userinfo is rejected outright.
        assert!(!matches(
            "https://example.com",
            "https://example.com@evil.com/"
        ));
        assert!(!matches(
            "https://example.com@evil.com",
            "https://example.com/"
        ));
        assert!(!matches("example.com@evil.com", "https://example.com/"));
        assert!(!matches(
            "https://example.com",
            "https://user:pass@example.com/"
        ));
        // Non-http(s) page schemes never match.
        assert!(!matches("https://example.com", "ftp://example.com/"));
        assert!(!matches("https://example.com", "javascript://example.com/"));
        assert!(!matches("https://example.com", "chrome://extensions/"));
        assert!(!matches("https://example.com", "example.com/login"));
        // Non-http(s) item schemes never match.
        assert!(!matches("ftp://example.com", "https://example.com/"));
        assert!(!matches("//example.com", "https://example.com/"));
        assert!(!matches(
            "mailto:someone@example.com",
            "https://example.com/"
        ));
        // Backslash tricks.
        assert!(!matches(
            "https://example.com",
            "https://example.com\\@evil.com/"
        ));
        assert!(!matches(
            "https://example.com\\@evil.com",
            "https://evil.com/"
        ));
    }

    #[test]
    fn http_rules() {
        // HTTP page on a real host: never.
        assert!(!matches("https://example.com", "http://example.com/"));
        assert!(!matches("example.com", "http://example.com/"));
        assert!(!matches("http://example.com", "http://example.com/"));
        // Item stored as http:// on a real host must not match the https page.
        assert!(!matches("http://example.com", "https://example.com/"));
        assert!(!matches("http://www.example.com", "https://example.com/"));
        // Localhost dev: http allowed for localhost / 127.0.0.1 / [::1].
        assert!(matches(
            "http://localhost:3000",
            "http://localhost:5173/login"
        ));
        assert!(matches("localhost:3000", "http://localhost/"));
        assert!(matches("http://127.0.0.1:8000", "http://127.0.0.1/"));
        assert!(matches("http://[::1]:8000", "http://[::1]/"));
        assert!(matches("https://localhost", "http://localhost/"));
        // Other loopback forms are not in the allowed set.
        assert!(!matches("http://127.0.0.2", "http://127.0.0.2/"));
        assert!(!matches("http://app.localhost", "http://app.localhost/"));
        assert!(!matches(
            "http://localhost.evil.com",
            "http://localhost.evil.com/"
        ));
        // localhost and 127.0.0.1 are different hosts for matching.
        assert!(!matches("http://localhost", "http://127.0.0.1/"));
        assert!(!matches("http://127.0.0.1", "http://localhost/"));
    }

    #[test]
    fn case_port_and_trailing_dot() {
        assert!(matches("HTTPS://EXAMPLE.COM/Login", "https://example.com/"));
        assert!(matches("https://example.com", "https://EXAMPLE.com/"));
        assert!(matches("Example.COM", "https://www.example.COM/"));
        // Ports are ignored for matching.
        assert!(matches("https://example.com:8443", "https://example.com/"));
        assert!(matches("https://example.com", "https://example.com:8443/"));
        assert!(matches("example.com:8443/login", "https://example.com/"));
        // Trailing dot normalized on both sides.
        assert!(matches("https://example.com.", "https://example.com/"));
        assert!(matches("https://example.com", "https://example.com./"));
        assert!(matches("example.com.", "https://www.example.com./"));
        // Invalid ports reject the URL.
        assert!(!matches(
            "https://example.com",
            "https://example.com:99999/"
        ));
        assert!(!matches("https://example.com", "https://example.com:abc/"));
        assert!(!matches("https://example.com:0", "https://example.com/"));
    }

    #[test]
    fn bare_item_urls_and_garbage() {
        assert!(matches("example.com", "https://example.com/login?next=/x"));
        assert!(matches("example.com/login", "https://example.com/"));
        assert!(matches("www.example.com/login", "https://example.com/"));
        assert!(matches("example.com?next=/home", "https://example.com/"));
        // Garbage item URLs match nothing.
        assert!(!matches("", "https://example.com/"));
        assert!(!matches("   ", "https://example.com/"));
        assert!(!matches("not a url", "https://example.com/"));
        assert!(!matches("https://", "https://example.com/"));
        assert!(!matches("https://exa mple.com", "https://example.com/"));
        assert!(!matches("https://.example.com", "https://example.com/"));
        assert!(!matches("https://example..com", "https://example.com/"));
        assert!(!matches("https://-example.com", "https://example.com/"));
        assert!(!matches("https://example_com", "https://example.com/"));
        // Garbage page URLs match nothing.
        assert!(!matches("https://example.com", ""));
        assert!(!matches("https://example.com", "not a url"));
        assert!(!matches("https://example.com", "https://"));
    }

    #[test]
    fn page_url_validation() {
        assert_eq!(
            parse_page_url("https://www.Example.com.:8443/x")
                .unwrap()
                .host,
            "www.example.com"
        );
        assert_eq!(parse_page_url("http://[0:0::1]:3000/").unwrap().host, "::1");
        assert!(parse_page_url("http://example.com/").is_err());
        assert!(parse_page_url("https://example.com@evil.com/").is_err());
        assert!(parse_page_url("file:///etc/passwd").is_err());
        assert!(parse_page_url("https://exa%6dple.com/").is_err());
    }
}
