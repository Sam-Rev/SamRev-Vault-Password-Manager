//! Phase 4 extension IPC tests: protocol handler + real Unix socket
//! round-trip. Sample data only, temp dirs, cheap Argon2id parameters.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use samrev_command_core::extension::{
    bind_ipc_socket, handle_request, spawn_ipc_server, MAX_FRAME_BYTES,
};
use samrev_command_core::{ItemInput, KdfParams, VaultService};
use serde_json::{json, Value};

const MASTER: &str = "correct horse battery staple";

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    dir: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "samrev-extension-ipc-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn vault_path(&self) -> PathBuf {
        self.dir.join("vault.samrev")
    }

    fn socket_path(&self) -> PathBuf {
        self.dir.join("ipc.sock")
    }

    fn created_service(&self) -> VaultService {
        let mut svc = VaultService::new(self.vault_path());
        svc.create_with_params(
            MASTER.to_string(),
            KdfParams {
                m_cost_kib: 8 * 1024,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .expect("create with fast params");
        svc
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn add(svc: &mut VaultService, title: &str, username: &str, password: &str, url: &str) -> String {
    svc.add_item(ItemInput {
        title: title.to_string(),
        username: username.to_string(),
        password: Some(password.to_string()),
        url: url.to_string(),
        notes: String::new(),
        category: "Sample".to_string(),
        tags: Vec::new(),
        favorite: false,
        ..ItemInput::default()
    })
    .expect("add sample item")
    .id
}

fn req(svc: &mut VaultService, request: Value) -> Value {
    handle_request(svc, &request)
}

fn err_code(response: &Value) -> &str {
    assert_eq!(response["ok"], json!(false), "expected error: {response}");
    response["error"]["code"].as_str().expect("error code")
}

#[test]
fn status_before_create_and_locked_refuses_everything_else() {
    let tmp = TempDir::new("locked");
    let mut svc = VaultService::new(tmp.vault_path());

    // No vault yet: status answers, everything else is locked.
    let r = req(&mut svc, json!({"id": 1, "type": "status"}));
    assert_eq!(r["id"], json!(1));
    assert_eq!(r["result"]["running"], json!(true));
    assert_eq!(r["result"]["exists"], json!(false));
    assert_eq!(r["result"]["locked"], json!(true));
    assert_eq!(r["result"]["recovery_enabled"], json!(false));

    let mut svc = tmp.created_service();
    let id = add(
        &mut svc,
        "Example",
        "samir@example.com",
        "sample-pass-1",
        "https://example.com",
    );
    svc.lock();

    let r = req(&mut svc, json!({"type": "status"}));
    assert_eq!(r["id"], Value::Null);
    assert_eq!(r["result"]["exists"], json!(true));
    assert_eq!(r["result"]["locked"], json!(true));

    for request in [
        json!({"type": "matches_for_url", "url": "https://example.com/"}),
        json!({"type": "search_items", "query": "exa", "url": "https://example.com/"}),
        json!({"type": "fill_item", "item_id": id, "url": "https://example.com/"}),
        json!({"type": "check_login", "url": "https://example.com/",
               "username": "samir@example.com", "password": "sample-pass-1"}),
        json!({"type": "save_login", "url": "https://example.com/",
               "username": "a@b.c", "password": "sample-pass-2"}),
        json!({"type": "update_password", "item_id": id, "url": "https://example.com/",
               "password": "sample-pass-3"}),
        // Generator over IPC is refused while locked too.
        json!({"type": "generate_password", "length": 20,
               "include_symbols": true, "include_numbers": true,
               "exclude_ambiguous": false}),
        json!({"type": "generate_passphrase", "word_count": 6,
               "separator": "-", "capitalize": true, "include_number": true}),
        json!({"type": "generate_username", "mode": "word",
               "capitalize": true, "include_number": true,
               "separator": "-", "length": 16}),
    ] {
        let r = req(&mut svc, request);
        assert_eq!(err_code(&r), "locked", "response: {r}");
    }
}

#[test]
fn unlocked_matches_fill_search_and_generate() {
    let tmp = TempDir::new("unlocked");
    let mut svc = tmp.created_service();
    let example_id = add(
        &mut svc,
        "Example",
        "samir@example.com",
        "sample-pass-1",
        "https://www.example.com/login",
    );
    add(
        &mut svc,
        "Other",
        "samir@other.test",
        "sample-pass-2",
        "other.test",
    );
    add(
        &mut svc,
        "Subdomain",
        "samir@app.example.com",
        "sample-pass-3",
        "https://app.example.com",
    );

    // matches_for_url: exact/www only, no password in the payload.
    let r = req(
        &mut svc,
        json!({"id": "m1", "type": "matches_for_url", "url": "https://example.com/login"}),
    );
    assert_eq!(r["id"], json!("m1"));
    assert_eq!(r["result"]["host"], json!("example.com"));
    let items = r["result"]["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], json!(example_id));
    assert_eq!(items[0]["username"], json!("samir@example.com"));
    assert!(items[0].get("password").is_none());
    assert!(!r.to_string().contains("sample-pass"));

    // HTTP page on a real host is refused.
    let r = req(
        &mut svc,
        json!({"type": "matches_for_url", "url": "http://example.com/"}),
    );
    assert_eq!(err_code(&r), "invalid_url");

    // fill_item: host re-validated in Rust.
    let r = req(
        &mut svc,
        json!({"type": "fill_item", "item_id": example_id, "url": "https://example.com/"}),
    );
    assert_eq!(r["result"]["username"], json!("samir@example.com"));
    assert_eq!(r["result"]["password"], json!("sample-pass-1"));

    for bad_url in ["https://app.example.com/", "https://example.com.evil.com/"] {
        let r = req(
            &mut svc,
            json!({"type": "fill_item", "item_id": example_id, "url": bad_url}),
        );
        assert_eq!(err_code(&r), "host_mismatch", "url {bad_url}: {r}");
        assert!(!r.to_string().contains("sample-pass"));
    }
    // Userinfo page URL is rejected at parse time.
    let r = req(
        &mut svc,
        json!({"type": "fill_item", "item_id": example_id,
               "url": "https://example.com@evil.com/"}),
    );
    assert_eq!(err_code(&r), "invalid_url");
    assert!(!r.to_string().contains("sample-pass"));
    let r = req(
        &mut svc,
        json!({"type": "fill_item", "item_id": example_id, "url": "http://example.com/"}),
    );
    assert_eq!(err_code(&r), "invalid_url");
    let r = req(
        &mut svc,
        json!({"type": "fill_item", "item_id": "no-such-id", "url": "https://example.com/"}),
    );
    assert_eq!(err_code(&r), "not_found");

    // search_items: flags only the current site; still answers (all
    // flags false) on a non-HTTPS page, metadata only.
    let r = req(
        &mut svc,
        json!({"type": "search_items", "query": "samir", "url": "https://example.com/"}),
    );
    let items = r["result"]["items"].as_array().expect("items");
    assert_eq!(items.len(), 3);
    for item in items {
        let expect = item["id"] == json!(example_id);
        assert_eq!(item["matches_current_site"], json!(expect), "item: {item}");
        assert!(item.get("password").is_none());
    }
    let r = req(
        &mut svc,
        json!({"type": "search_items", "query": "example", "url": "http://example.com/"}),
    );
    let items = r["result"]["items"].as_array().expect("items");
    assert!(!items.is_empty());
    assert!(items
        .iter()
        .all(|item| item["matches_current_site"] == json!(false)));

    // generate_password honors the config.
    let r = req(
        &mut svc,
        json!({"type": "generate_password", "length": 24,
               "include_symbols": false, "include_numbers": true,
               "exclude_ambiguous": true}),
    );
    let generated = r["result"]["password"].as_str().expect("password");
    assert_eq!(generated.chars().count(), 24);
    let r = req(
        &mut svc,
        json!({"type": "generate_password", "length": 4,
               "include_symbols": true, "include_numbers": true,
               "exclude_ambiguous": false}),
    );
    assert_eq!(err_code(&r), "invalid_request");
}

#[test]
fn generator_ipc_new_fields_and_types() {
    let tmp = TempDir::new("generator-ipc");
    let mut svc = tmp.created_service();

    // New fields honored: no uppercase, minimums enforced.
    for _ in 0..50 {
        let r = req(
            &mut svc,
            json!({"type": "generate_password", "length": 30,
                   "include_uppercase": false, "include_lowercase": true,
                   "include_numbers": true, "include_symbols": true,
                   "min_numbers": 5, "min_special": 5,
                   "exclude_ambiguous": false}),
        );
        let generated = r["result"]["password"].as_str().expect("password");
        assert_eq!(generated.chars().count(), 30);
        assert!(
            !generated.chars().any(|c| c.is_ascii_uppercase()),
            "{generated}"
        );
        assert!(
            generated.chars().filter(|c| c.is_ascii_digit()).count() >= 5,
            "{generated}"
        );
        assert!(
            generated
                .chars()
                .filter(|c| "!@#$%^&*".contains(*c))
                .count()
                >= 5,
            "{generated}"
        );
    }

    // Backward compat: old client shape (no new fields) with numbers and
    // symbols off must not error on the defaulted minimums.
    let r = req(
        &mut svc,
        json!({"type": "generate_password", "length": 24,
               "include_symbols": false, "include_numbers": false,
               "exclude_ambiguous": false}),
    );
    let generated = r["result"]["password"].as_str().expect("password");
    assert!(
        generated.chars().all(|c| c.is_ascii_alphabetic()),
        "{generated}"
    );

    // Old client shape with defaults only.
    let r = req(&mut svc, json!({"type": "generate_password"}));
    assert_eq!(
        r["result"]["password"].as_str().expect("password").len(),
        20
    );

    // Invalid combinations -> invalid_request with the validation message.
    for (request, needle) in [
        (
            json!({"type": "generate_password", "length": 11}),
            "between 12 and 128",
        ),
        (
            json!({"type": "generate_password", "length": 129}),
            "between 12 and 128",
        ),
        (
            json!({"type": "generate_password", "length": 20,
                   "include_numbers": false, "min_numbers": 3}),
            "min_numbers",
        ),
        (
            json!({"type": "generate_password", "length": 20,
                   "include_symbols": false, "min_special": 3}),
            "min_special",
        ),
        (
            json!({"type": "generate_password", "length": 12,
                   "min_numbers": 8, "min_special": 8}),
            "minimums",
        ),
        (
            json!({"type": "generate_password", "length": 20,
                   "include_uppercase": false, "include_lowercase": false,
                   "include_numbers": false, "include_symbols": false,
                   "min_numbers": 0, "min_special": 0}),
            "at least one character class",
        ),
        (
            json!({"type": "generate_password", "length": "twenty"}),
            "length",
        ),
    ] {
        let r = req(&mut svc, request);
        assert_eq!(err_code(&r), "invalid_request", "response: {r}");
        assert!(
            r["error"]["message"].as_str().unwrap().contains(needle),
            "response: {r}"
        );
    }

    // generate_passphrase unlocked.
    let r = req(
        &mut svc,
        json!({"type": "generate_passphrase", "word_count": 6,
               "separator": "-", "capitalize": true, "include_number": true}),
    );
    let value = r["result"]["value"].as_str().expect("passphrase value");
    assert_eq!(
        value.chars().filter(|c| c.is_ascii_uppercase()).count(),
        6,
        "{value}"
    );
    assert!(value.chars().last().unwrap().is_ascii_digit(), "{value}");
    let entropy = r["result"]["entropy_bits"].as_f64().expect("entropy_bits");
    assert!((entropy - (6.0 * 7776f64.log2() + 10f64.log2())).abs() < 1e-9);

    // Defaults when fields are absent.
    let r = req(&mut svc, json!({"type": "generate_passphrase"}));
    assert!(r["result"]["value"].as_str().is_some(), "response: {r}");

    for request in [
        json!({"type": "generate_passphrase", "word_count": 2}),
        json!({"type": "generate_passphrase", "word_count": 13}),
        json!({"type": "generate_passphrase", "separator": "/"}),
    ] {
        let r = req(&mut svc, request);
        assert_eq!(err_code(&r), "invalid_request", "response: {r}");
    }

    // generate_username unlocked: word and random modes.
    let r = req(
        &mut svc,
        json!({"type": "generate_username", "mode": "word",
               "capitalize": true, "include_number": true,
               "separator": "-", "length": 16}),
    );
    let username = r["result"]["username"].as_str().expect("username");
    let (adjective, rest) = username.split_once('-').unwrap();
    assert!(adjective.chars().next().unwrap().is_ascii_uppercase());
    assert!(rest[rest.len() - 2..].chars().all(|c| c.is_ascii_digit()));

    let r = req(
        &mut svc,
        json!({"type": "generate_username", "mode": "random", "length": 12}),
    );
    let username = r["result"]["username"].as_str().expect("username");
    assert_eq!(username.len(), 12);
    assert!(username.chars().next().unwrap().is_ascii_lowercase());
    assert!(username
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));

    let r = req(&mut svc, json!({"type": "generate_username"}));
    assert!(r["result"]["username"].as_str().is_some(), "response: {r}");

    for request in [
        json!({"type": "generate_username", "mode": "bogus"}),
        json!({"type": "generate_username", "mode": "random", "length": 7}),
        json!({"type": "generate_username", "mode": "word", "separator": "/"}),
    ] {
        let r = req(&mut svc, request);
        assert_eq!(err_code(&r), "invalid_request", "response: {r}");
    }
}

#[test]
fn check_save_update_flow() {
    let tmp = TempDir::new("save-update");
    let mut svc = tmp.created_service();
    let id = add(
        &mut svc,
        "Example",
        "samir@example.com",
        "sample-pass-1",
        "example.com",
    );

    // check_login: new / existing_same / existing_changed, and the stored
    // password never appears in any response.
    let r = req(
        &mut svc,
        json!({"type": "check_login", "url": "https://example.com/login",
               "username": "someone-else@example.com", "password": "whatever-1"}),
    );
    assert_eq!(r["result"]["state"], json!("new"));
    assert_eq!(r["result"]["item_id"], Value::Null);
    assert_eq!(r["result"]["title"], Value::Null);

    let r = req(
        &mut svc,
        json!({"type": "check_login", "url": "https://www.example.com/login",
               "username": "Samir@Example.com", "password": "sample-pass-1"}),
    );
    assert_eq!(r["result"]["state"], json!("existing_same"));
    assert_eq!(r["result"]["item_id"], json!(id));
    assert_eq!(r["result"]["title"], json!("Example"));
    assert!(!r.to_string().contains("sample-pass-1"));

    let r = req(
        &mut svc,
        json!({"type": "check_login", "url": "https://example.com/login",
               "username": "samir@example.com", "password": "sample-pass-CHANGED"}),
    );
    assert_eq!(r["result"]["state"], json!("existing_changed"));
    assert_eq!(r["result"]["item_id"], json!(id));
    assert!(!r.to_string().contains("sample-pass-1"));

    // check on http / lookalike pages is refused.
    let r = req(
        &mut svc,
        json!({"type": "check_login", "url": "http://example.com/",
               "username": "samir@example.com", "password": "x"}),
    );
    assert_eq!(err_code(&r), "invalid_url");

    // save_login: duplicate host+username refused (www/case variants too).
    let r = req(
        &mut svc,
        json!({"type": "save_login", "url": "https://www.example.com/login",
               "username": "SAMIR@example.com", "password": "sample-pass-9"}),
    );
    assert_eq!(err_code(&r), "already_exists");

    // New login on a new site; title defaults to the host, URL stored as
    // origin only (no path/query tokens).
    let r = req(
        &mut svc,
        json!({"type": "save_login",
               "url": "https://newsite.test/login?token=secret-token",
               "username": "samir@newsite.test", "password": "sample-pass-2"}),
    );
    assert_eq!(r["ok"], json!(true), "response: {r}");
    assert_eq!(r["result"]["item"]["title"], json!("newsite.test"));
    assert_eq!(r["result"]["item"]["url"], json!("https://newsite.test"));
    assert!(!r.to_string().contains("secret-token"));
    assert!(!r.to_string().contains("sample-pass-2"));

    // Explicit title is kept.
    let r = req(
        &mut svc,
        json!({"type": "save_login", "url": "https://third.test/",
               "title": "Third Site", "username": "samir",
               "password": "sample-pass-3"}),
    );
    assert_eq!(r["result"]["item"]["title"], json!("Third Site"));

    // update_password: host re-validated, other fields preserved, old
    // password archived into history by the normal update path.
    let r = req(
        &mut svc,
        json!({"type": "update_password", "item_id": id,
               "url": "https://evil.com/", "password": "sample-pass-new"}),
    );
    assert_eq!(err_code(&r), "host_mismatch");

    let r = req(
        &mut svc,
        json!({"type": "update_password", "item_id": id,
               "url": "https://www.example.com/settings",
               "password": "sample-pass-new"}),
    );
    assert_eq!(r["ok"], json!(true), "response: {r}");
    assert_eq!(r["result"]["item"]["title"], json!("Example"));
    assert_eq!(r["result"]["item"]["username"], json!("samir@example.com"));
    assert_eq!(r["result"]["item"]["url"], json!("example.com"));
    assert_eq!(r["result"]["item"]["category"], json!("Sample"));

    let history = svc.item_history(&id).expect("history");
    assert_eq!(history.len(), 1);
    assert_eq!(
        svc.reveal_history_password(&id, 0).expect("reveal history"),
        "sample-pass-1"
    );
    // And check_login now sees the new password as existing_same.
    let r = req(
        &mut svc,
        json!({"type": "check_login", "url": "https://example.com/",
               "username": "samir@example.com", "password": "sample-pass-new"}),
    );
    assert_eq!(r["result"]["state"], json!("existing_same"));
}

#[test]
fn malformed_requests_get_structured_errors() {
    let tmp = TempDir::new("malformed");
    let mut svc = tmp.created_service();

    for (request, code) in [
        (json!("not an object"), "invalid_request"),
        (
            json!({"id": {"nested": true}, "type": "status"}),
            "invalid_request",
        ),
        (json!({"type": "no_such_type"}), "invalid_request"),
        (json!({"url": "https://example.com/"}), "invalid_request"),
        (json!({"type": "matches_for_url"}), "invalid_request"),
        (
            json!({"type": "matches_for_url", "url": 42}),
            "invalid_request",
        ),
        (
            json!({"type": "save_login", "url": "https://example.com/",
                   "username": "", "password": "x"}),
            "invalid_request",
        ),
        (
            json!({"type": "save_login", "url": "https://example.com/",
                   "username": "a@b.c", "password": ""}),
            "invalid_request",
        ),
    ] {
        let r = req(&mut svc, request);
        assert_eq!(err_code(&r), code, "response: {r}");
    }
    // id is echoed even on errors when it is a string/number.
    let r = req(&mut svc, json!({"id": 7, "type": "no_such_type"}));
    assert_eq!(r["id"], json!(7));
}

// ---------------------------------------------------------------------------
// Real Unix socket round-trip
// ---------------------------------------------------------------------------

fn write_frame(stream: &mut UnixStream, payload: &[u8]) {
    stream
        .write_all(&(payload.len() as u32).to_le_bytes())
        .expect("write header");
    stream.write_all(payload).expect("write payload");
    stream.flush().expect("flush");
}

fn read_frame(stream: &mut UnixStream) -> Option<Vec<u8>> {
    let mut header = [0u8; 4];
    match stream.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return None,
        Err(e) => panic!("read header: {e}"),
    }
    let len = u32::from_le_bytes(header) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).expect("read payload");
    Some(payload)
}

fn rpc(stream: &mut UnixStream, request: Value) -> Value {
    write_frame(stream, request.to_string().as_bytes());
    let payload = read_frame(stream).expect("response frame");
    serde_json::from_slice(&payload).expect("response JSON")
}

#[test]
fn unix_socket_round_trip_and_frame_robustness() {
    let tmp = TempDir::new("socket");
    let mut svc = tmp.created_service();
    let id = add(
        &mut svc,
        "Example",
        "samir@example.com",
        "sample-pass-1",
        "https://example.com",
    );
    let service = Arc::new(Mutex::new(svc));
    let socket = tmp.socket_path();
    let _server = spawn_ipc_server(socket.clone(), Arc::clone(&service)).expect("spawn IPC");

    // Socket file is same-user only.
    let mode = std::fs::metadata(&socket)
        .expect("socket metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // A second bind while the first is listening fails and leaves it alone.
    let second = bind_ipc_socket(&socket);
    assert_eq!(
        second.expect_err("second bind must fail").kind(),
        std::io::ErrorKind::AlreadyExists
    );

    // Multiple requests over one connection.
    let mut stream = UnixStream::connect(&socket).expect("connect");
    let r = rpc(&mut stream, json!({"id": 1, "type": "status"}));
    assert_eq!(r["result"]["locked"], json!(false));
    let r = rpc(
        &mut stream,
        json!({"id": 2, "type": "fill_item", "item_id": id, "url": "https://example.com/"}),
    );
    assert_eq!(r["result"]["password"], json!("sample-pass-1"));

    // Malformed JSON frame: structured error, connection stays usable.
    write_frame(&mut stream, b"{not json");
    let payload = read_frame(&mut stream).expect("error frame");
    let r: Value = serde_json::from_slice(&payload).expect("error JSON");
    assert_eq!(err_code(&r), "invalid_request");
    let r = rpc(&mut stream, json!({"id": 3, "type": "status"}));
    assert_eq!(r["id"], json!(3));
    assert_eq!(r["ok"], json!(true));

    // Locking through the shared service is seen over IPC.
    service.lock().expect("lock service").lock();
    let r = rpc(
        &mut stream,
        json!({"type": "matches_for_url", "url": "https://example.com/"}),
    );
    assert_eq!(err_code(&r), "locked");
    let r = rpc(&mut stream, json!({"type": "status"}));
    assert_eq!(r["result"]["locked"], json!(true));
    drop(stream);

    // Oversized frame: error response, then the server closes.
    let mut stream = UnixStream::connect(&socket).expect("connect 2");
    stream
        .write_all(&((MAX_FRAME_BYTES as u32 + 1).to_le_bytes()))
        .expect("write oversized header");
    stream.flush().expect("flush");
    let payload = read_frame(&mut stream).expect("oversized error frame");
    let r: Value = serde_json::from_slice(&payload).expect("error JSON");
    assert_eq!(err_code(&r), "invalid_request");
    assert!(read_frame(&mut stream).is_none(), "server must close");
    drop(stream);

    // A fresh connection still works after all that (no panic, no wedge).
    let mut stream = UnixStream::connect(&socket).expect("connect 3");
    let r = rpc(&mut stream, json!({"type": "status"}));
    assert_eq!(r["ok"], json!(true));
}

#[test]
fn stale_socket_file_is_cleaned_up() {
    let tmp = TempDir::new("stale");
    let socket = tmp.socket_path();
    // Leftover regular file where the socket should be.
    std::fs::write(&socket, b"stale").expect("write stale file");
    let svc = tmp.created_service();
    let _server =
        spawn_ipc_server(socket.clone(), Arc::new(Mutex::new(svc))).expect("spawn over stale");
    let mut stream = UnixStream::connect(&socket).expect("connect");
    let r = rpc(&mut stream, json!({"type": "status"}));
    assert_eq!(r["result"]["running"], json!(true));
}

#[test]
fn phase5_totp_code_ipc_and_non_logins_invisible() {
    let tmp = TempDir::new("phase5-totp");
    let mut svc = tmp.created_service();

    // Login with TOTP on example.com.
    let totp_id = svc
        .add_item(ItemInput {
            item_type: Some("login".to_string()),
            title: "Example".to_string(),
            username: "samir@example.com".to_string(),
            password: Some("sample-pass-1".to_string()),
            url: "https://example.com".to_string(),
            category: "Sample".to_string(),
            totp: Some("JBSWY3DPEHPK3PXP".to_string()),
            ..ItemInput::default()
        })
        .unwrap()
        .id;
    // Login without TOTP on the same host.
    let plain_id = add(
        &mut svc,
        "Example Plain",
        "other@example.com",
        "sample-pass-2",
        "https://example.com",
    );
    // Non-logins that would match the host/username if type were ignored.
    let note_id = svc
        .add_item(ItemInput {
            item_type: Some("note".to_string()),
            title: "Example Note".to_string(),
            username: "samir@example.com".to_string(),
            url: "https://example.com".to_string(),
            note_body: "fake note body".to_string(),
            ..ItemInput::default()
        })
        .unwrap()
        .id;
    let card_id = svc
        .add_item(ItemInput {
            item_type: Some("card".to_string()),
            title: "Example Card".to_string(),
            username: "samir@example.com".to_string(),
            url: "https://example.com".to_string(),
            cardholder: "SAMIR SAMPLE".to_string(),
            card_number: Some("4242424242424242".to_string()),
            cvv: Some("737".to_string()),
            ..ItemInput::default()
        })
        .unwrap()
        .id;
    let identity_id = svc
        .add_item(ItemInput {
            item_type: Some("identity".to_string()),
            title: "Example Identity".to_string(),
            username: "samir@example.com".to_string(),
            url: "https://example.com".to_string(),
            full_name: "Samir Sample".to_string(),
            ..ItemInput::default()
        })
        .unwrap()
        .id;

    // Matches: logins only, with has_totp flags.
    let r = req(
        &mut svc,
        json!({"type": "matches_for_url", "url": "https://example.com/login"}),
    );
    assert_eq!(r["ok"], json!(true), "response: {r}");
    let items = r["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "non-logins in matches: {r}");
    let by_id = |id: &str| items.iter().find(|i| i["id"] == json!(id)).unwrap();
    assert_eq!(by_id(&totp_id)["has_totp"], json!(true));
    assert_eq!(by_id(&plain_id)["has_totp"], json!(false));

    // Search: logins only, even when non-login titles match.
    let r = req(
        &mut svc,
        json!({"type": "search_items", "query": "Example", "url": "https://example.com/"}),
    );
    let items = r["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "non-logins in search: {r}");
    assert!(items.iter().all(|i| i.get("has_totp").is_some()));

    // Fill refuses non-logins as not_found.
    for id in [&note_id, &card_id, &identity_id] {
        let r = req(
            &mut svc,
            json!({"type": "fill_item", "item_id": id, "url": "https://example.com/"}),
        );
        assert_eq!(err_code(&r), "not_found", "fill non-login: {r}");
        let r = req(
            &mut svc,
            json!({"type": "totp_code", "item_id": id, "url": "https://example.com/"}),
        );
        assert_eq!(err_code(&r), "not_found", "totp non-login: {r}");
    }

    // Correct host: code shape per contract {code, period, seconds_remaining}.
    let r = req(
        &mut svc,
        json!({"id": 7, "type": "totp_code", "item_id": totp_id, "url": "https://www.example.com/login"}),
    );
    assert_eq!(r["ok"], json!(true), "response: {r}");
    assert_eq!(r["id"], json!(7));
    let result = &r["result"];
    let code = result["code"].as_str().unwrap();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(result["period"], json!(30));
    let remaining = result["seconds_remaining"].as_u64().unwrap();
    assert!((1..=30).contains(&remaining));
    assert!(
        result.get("digits").is_none(),
        "IPC shape has no digits: {r}"
    );
    assert!(
        !r.to_string().contains("JBSWY3DPEHPK3PXP"),
        "totp secret over IPC: {r}"
    );

    // Host mismatch refuses, exactly like fill_item.
    let r = req(
        &mut svc,
        json!({"type": "totp_code", "item_id": totp_id, "url": "https://evil.example/"}),
    );
    assert_eq!(err_code(&r), "host_mismatch");
    let r = req(
        &mut svc,
        json!({"type": "totp_code", "item_id": totp_id, "url": "http://example.com/"}),
    );
    assert_eq!(err_code(&r), "invalid_url");

    // Login without TOTP: clear invalid_request, not a code.
    let r = req(
        &mut svc,
        json!({"type": "totp_code", "item_id": plain_id, "url": "https://example.com/"}),
    );
    assert_eq!(err_code(&r), "invalid_request");

    // update_password preserves the TOTP config.
    let r = req(
        &mut svc,
        json!({"type": "update_password", "item_id": totp_id,
               "url": "https://example.com/", "password": "sample-pass-9"}),
    );
    assert_eq!(r["ok"], json!(true), "response: {r}");
    let r = req(
        &mut svc,
        json!({"type": "totp_code", "item_id": totp_id, "url": "https://example.com/"}),
    );
    assert_eq!(r["ok"], json!(true), "totp after password update: {r}");

    // Locked refuses totp_code (and matches) like everything else.
    svc.lock();
    for request in [
        json!({"type": "totp_code", "item_id": totp_id, "url": "https://example.com/"}),
        json!({"type": "matches_for_url", "url": "https://example.com/"}),
    ] {
        let r = req(&mut svc, request);
        assert_eq!(err_code(&r), "locked", "response: {r}");
    }
}
