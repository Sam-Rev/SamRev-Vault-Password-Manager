//! Native-host tests: framing, proxying to a fake desktop socket, and
//! the structured desktop-not-running error. Sample data only.

use std::io::Cursor;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use samrev_native_host::{handle_one, read_frame, run, socket_path, write_frame, MAX_FRAME_BYTES};
use serde_json::{json, Value};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    dir: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "samrev-native-host-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("ipc.sock")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn frame_encode_decode_round_trip() {
    let mut buf: Vec<u8> = Vec::new();
    write_frame(&mut buf, b"{\"id\":1}").expect("write 1");
    write_frame(&mut buf, b"").expect("write empty");
    write_frame(&mut buf, &[0u8; 1000]).expect("write big-ish");

    // 4-byte little-endian length prefix.
    assert_eq!(&buf[0..4], &8u32.to_le_bytes());

    let mut cursor = Cursor::new(buf);
    assert_eq!(
        read_frame(&mut cursor).expect("read 1"),
        Some(b"{\"id\":1}".to_vec())
    );
    assert_eq!(read_frame(&mut cursor).expect("read empty"), Some(vec![]));
    assert_eq!(
        read_frame(&mut cursor).expect("read big-ish"),
        Some(vec![0u8; 1000])
    );
    // Clean EOF at a frame boundary.
    assert_eq!(read_frame(&mut cursor).expect("read eof"), None);
}

#[test]
fn frame_oversized_and_partial_are_errors() {
    // Declared length over the cap.
    let mut buf = ((MAX_FRAME_BYTES as u32) + 1).to_le_bytes().to_vec();
    buf.extend_from_slice(b"tiny");
    let mut cursor = Cursor::new(buf);
    let err = read_frame(&mut cursor).expect_err("oversized must error");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    // Partial header, then EOF.
    let mut cursor = Cursor::new(vec![5u8, 0]);
    let err = read_frame(&mut cursor).expect_err("partial header must error");
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

    // Header promises more payload than arrives.
    let mut buf = 10u32.to_le_bytes().to_vec();
    buf.extend_from_slice(b"abc");
    let mut cursor = Cursor::new(buf);
    assert!(read_frame(&mut cursor).is_err());
}

/// Spawn a fake desktop: accepts `connections` connections, records the
/// request bytes of each, replies with a canned response echoing nothing
/// (fixed bytes, so the test proves verbatim forwarding both ways).
type ReceivedRequests = Arc<Mutex<Vec<Vec<u8>>>>;

fn fake_desktop(
    socket: PathBuf,
    connections: usize,
    reply: Vec<u8>,
) -> (ReceivedRequests, std::thread::JoinHandle<()>) {
    let listener = UnixListener::bind(&socket).expect("bind fake desktop");
    let received = Arc::new(Mutex::new(Vec::new()));
    let received_clone = Arc::clone(&received);
    let handle = std::thread::spawn(move || {
        for _ in 0..connections {
            let (mut stream, _) = listener.accept().expect("accept");
            let request = read_frame(&mut stream)
                .expect("read request")
                .expect("request frame");
            received_clone.lock().expect("lock").push(request);
            write_frame(&mut stream, &reply).expect("write reply");
        }
    });
    (received, handle)
}

#[test]
fn proxy_forwards_bytes_verbatim() {
    let tmp = TempDir::new("proxy");
    let reply = br#"{"id":"abc","ok":true,"result":{"running":true}}"#.to_vec();
    let (received, server) = fake_desktop(tmp.socket(), 1, reply.clone());

    let request = br#"{"id":"abc","type":"status"}"#;
    let response = handle_one(request, &tmp.socket());
    assert_eq!(response, reply);
    server.join().expect("fake desktop thread");
    assert_eq!(
        received.lock().expect("lock").as_slice(),
        [request.to_vec()]
    );
}

#[test]
fn desktop_not_running_is_structured_and_echoes_id() {
    let tmp = TempDir::new("not-running");
    // No socket file at all.
    let response = handle_one(br#"{"id":42,"type":"status"}"#, &tmp.socket());
    let value: Value = serde_json::from_slice(&response).expect("JSON");
    assert_eq!(value["id"], json!(42));
    assert_eq!(value["ok"], json!(false));
    assert_eq!(value["error"]["code"], json!("desktop_not_running"));

    // String id echoed too.
    let response = handle_one(br#"{"id":"req-9","type":"matches_for_url"}"#, &tmp.socket());
    let value: Value = serde_json::from_slice(&response).expect("JSON");
    assert_eq!(value["id"], json!("req-9"));
    assert_eq!(value["error"]["code"], json!("desktop_not_running"));

    // Unparseable request: id null, still structured.
    let response = handle_one(b"{not json", &tmp.socket());
    let value: Value = serde_json::from_slice(&response).expect("JSON");
    assert_eq!(value["id"], Value::Null);
    assert_eq!(value["error"]["code"], json!("desktop_not_running"));

    // Stale socket file (nothing listening): same structured error.
    let listener = UnixListener::bind(tmp.socket()).expect("bind then drop");
    drop(listener);
    let response = handle_one(br#"{"id":1,"type":"status"}"#, &tmp.socket());
    let value: Value = serde_json::from_slice(&response).expect("JSON");
    assert_eq!(value["error"]["code"], json!("desktop_not_running"));
}

#[test]
fn run_loop_answers_each_message() {
    let tmp = TempDir::new("run-loop");
    let reply = br#"{"id":null,"ok":true,"result":{}}"#.to_vec();
    let (_received, server) = fake_desktop(tmp.socket(), 2, reply.clone());

    let mut input: Vec<u8> = Vec::new();
    write_frame(&mut input, br#"{"id":1,"type":"status"}"#).expect("frame 1");
    write_frame(&mut input, br#"{"id":2,"type":"status"}"#).expect("frame 2");

    let mut output: Vec<u8> = Vec::new();
    run(&mut Cursor::new(input), &mut output, &tmp.socket()).expect("run loop");
    server.join().expect("fake desktop thread");

    let mut cursor = Cursor::new(output);
    assert_eq!(read_frame(&mut cursor).expect("out 1"), Some(reply.clone()));
    assert_eq!(read_frame(&mut cursor).expect("out 2"), Some(reply));
    assert_eq!(read_frame(&mut cursor).expect("out eof"), None);
}

#[test]
fn run_loop_oversized_frame_reports_and_stops() {
    let tmp = TempDir::new("run-oversized");
    let mut input = ((MAX_FRAME_BYTES as u32) + 1).to_le_bytes().to_vec();
    input.extend_from_slice(b"junk");
    let mut output: Vec<u8> = Vec::new();
    run(&mut Cursor::new(input), &mut output, &tmp.socket()).expect("run loop");
    let mut cursor = Cursor::new(output);
    let payload = read_frame(&mut cursor)
        .expect("error frame")
        .expect("error payload");
    let value: Value = serde_json::from_slice(&payload).expect("JSON");
    assert_eq!(value["ok"], json!(false));
    assert_eq!(value["error"]["code"], json!("invalid_request"));
}

#[test]
fn socket_path_env_override_and_default() {
    // Tests in this binary run in parallel; env mutation is process-wide,
    // so keep this to a single test that sets and restores.
    let original = std::env::var_os("SAMREV_IPC_SOCKET");
    std::env::set_var("SAMREV_IPC_SOCKET", "/tmp/custom-samrev.sock");
    assert_eq!(socket_path(), PathBuf::from("/tmp/custom-samrev.sock"));
    std::env::remove_var("SAMREV_IPC_SOCKET");
    let default = socket_path();
    assert!(
        default.ends_with(".local/share/com.samrev.passwordmanagement/ipc.sock"),
        "default socket path: {default:?}"
    );
    if let Some(value) = original {
        std::env::set_var("SAMREV_IPC_SOCKET", value);
    }
}
