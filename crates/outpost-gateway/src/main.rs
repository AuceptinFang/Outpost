//! A temporary, isolated two-peer forwarding experiment on Linux.
#[cfg(unix)]
mod lab;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("outpost-gateway {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    #[cfg(unix)]
    if cfg!(target_os = "linux") {
        return match lab::run(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("outpost-gateway: {error}");
                ExitCode::FAILURE
            }
        };
    }
    eprintln!("This experiment requires Linux.");
    ExitCode::FAILURE
}
