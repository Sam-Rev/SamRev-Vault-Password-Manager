//! `samrev-native-host` entry point. All logic is in the library.
//! Payloads are never logged; stderr is only for fatal IO errors.

use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    let socket = samrev_native_host::socket_path();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    match samrev_native_host::run(&mut input, &mut output, &socket) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("samrev-native-host: fatal IO error");
            ExitCode::FAILURE
        }
    }
}
