#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    match aegis_arc::cli::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
