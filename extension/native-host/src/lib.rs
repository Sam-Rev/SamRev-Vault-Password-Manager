//! Native-messaging host for SamRev Password Management (Phase 4).
//!
//! Brave/Chromium launches this binary and speaks native messaging on
//! stdin/stdout: 4-byte little-endian length + UTF-8 JSON, max 1 MiB.
//! Each frame is forwarded unchanged to the desktop app's Unix socket
//! and the desktop's response frame is written back unchanged.
//!
//! This binary has NO vault access and no vault code: it cannot decrypt
//! anything, it stores nothing, and it never logs payloads. If the
//! desktop app is not running (socket missing/unreachable, or it dies
//! mid-request), it answers with a structured `desktop_not_running`
//! error, echoing the request `id` when the request was parseable.
//!
//! Socket path: `$SAMREV_IPC_SOCKET` if set, else
//! `$HOME/.local/share/com.samrev.passwordmanagement/ipc.sock`
//! (the Tauri app-data dir for identifier
//! `com.samrev.passwordmanagement` on Linux).

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use serde_json::{json, Value};

/// Maximum frame payload: 1 MiB (native-messaging limit).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Environment variable overriding the desktop IPC socket path.
pub const SOCKET_ENV: &str = "SAMREV_IPC_SOCKET";

/// Where the desktop app's IPC socket is expected.
pub fn socket_path() -> PathBuf {
    if let Some(path) = std::env::var_os(SOCKET_ENV) {
        if !path.is_empty() {
            return PathBuf::from(path);
        }
    }
    let home = std::env::var_os("HOME").unwrap_or_default();
    PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("com.samrev.passwordmanagement")
        .join("ipc.sock")
}

/// Write one length-prefixed frame.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Read one length-prefixed frame.
///
/// `Ok(None)` is a clean EOF at a frame boundary (browser closed the
/// port). An oversized declared length or a partial frame is an error;
/// the stream cannot be resynchronized after either.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let mut read = 0usize;
    while read < header.len() {
        match reader.read(&mut header[read..]) {
            Ok(0) => {
                return if read == 0 {
                    Ok(None)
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
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

fn error_response(id: Value, code: &str, message: &str) -> Vec<u8> {
    let value = json!({
        "id": id,
        "ok": false,
        "error": {"code": code, "message": message},
    });
    serde_json::to_vec(&value).unwrap_or_else(|_| b"{\"id\":null,\"ok\":false}".to_vec())
}

/// Extract the echoable request id (string or number), if parseable.
fn request_id(request: &[u8]) -> Value {
    match serde_json::from_slice::<Value>(request) {
        Ok(Value::Object(map)) => match map.get("id") {
            Some(v @ (Value::String(_) | Value::Number(_))) => v.clone(),
            _ => Value::Null,
        },
        _ => Value::Null,
    }
}

fn desktop_not_running(request: &[u8]) -> Vec<u8> {
    error_response(
        request_id(request),
        "desktop_not_running",
        "SamRev desktop app is not running",
    )
}

/// Forward one request frame to the desktop socket and return the
/// response payload. Any transport failure (desktop not running, socket
/// stale, desktop died mid-request, oversized/garbled response) becomes
/// a structured `desktop_not_running` error. The request bytes are
/// forwarded unchanged; they are never logged or stored.
pub fn handle_one(request: &[u8], socket: &std::path::Path) -> Vec<u8> {
    if request.len() > MAX_FRAME_BYTES {
        return error_response(request_id(request), "invalid_request", "frame too large");
    }
    let mut stream = match UnixStream::connect(socket) {
        Ok(stream) => stream,
        Err(_) => return desktop_not_running(request),
    };
    if write_frame(&mut stream, request).is_err() {
        return desktop_not_running(request);
    }
    match read_frame(&mut stream) {
        Ok(Some(response)) => response,
        _ => desktop_not_running(request),
    }
}

/// Native-messaging loop: read frames until EOF, answer each one.
/// A fresh desktop connection is opened per message, so the desktop can
/// be started/stopped while the browser port stays open.
pub fn run<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    socket: &std::path::Path,
) -> io::Result<()> {
    loop {
        match read_frame(input) {
            Ok(None) => return Ok(()), // browser closed the port
            Ok(Some(request)) => {
                let response = handle_one(&request, socket);
                write_frame(output, &response)?;
            }
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                // Oversized frame: report it, then stop — the stream
                // cannot be resynchronized.
                let _ = write_frame(
                    output,
                    &error_response(Value::Null, "invalid_request", "frame too large"),
                );
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}
