//! Policy diagnostics, resident WireGuard gateway daemon, and Linux lab mode.
#[cfg(unix)]
mod lab;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod serve;

use outpost_gateway::{Decision, check};
use std::{error::Error, path::Path, process::ExitCode};

#[tokio::main(flavor = "current_thread")]
async fn check_command(args: &[String]) -> Result<ExitCode, Box<dyn Error>> {
    let [db, user, device, dest] = args else {
        return Err("usage: outpost-gateway check SQLITE_PATH USER_ID DEVICE_ID DEST_IP".into());
    };
    let decision = check(Path::new(db), user.parse()?, device.parse()?, dest.parse()?).await?;
    println!("{}", serde_json::to_string(&decision)?);
    Ok(match decision {
        Decision::Allow { .. } => ExitCode::SUCCESS,
        Decision::Deny { .. } => ExitCode::FAILURE,
    })
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "check") {
        return check_command(&args[1..]).unwrap_or_else(|error| {
            eprintln!("outpost-gateway check: {error}");
            ExitCode::from(2)
        });
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if args.first().is_some_and(|arg| arg == "serve") {
        return match serve::run(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("outpost-gateway serve: {error:#}");
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if args.first().is_some_and(|arg| arg == "keygen") {
        return match serve::keygen(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("outpost-gateway keygen: {error:#}");
                ExitCode::FAILURE
            }
        };
    }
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
    eprintln!("usage: outpost-gateway serve|keygen|check|--version");
    ExitCode::FAILURE
}
