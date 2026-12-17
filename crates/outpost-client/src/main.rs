//! Local validation and limited two-device echo test.
mod lab;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, role, endpoint, key] if cmd == "lab-tun" => {
            if let Err(error) = lab::run(role, endpoint, Some(key)) {
                eprintln!("{error:#}");
                return ExitCode::FAILURE;
            }
        }
        [cmd, role, endpoint] if cmd == "lab" => {
            if let Err(error) = lab::run(role, endpoint, None) {
                eprintln!("{error:#}");
                return ExitCode::FAILURE;
            }
        }
        [cmd, targets] if cmd == "check" => match outpost_protocol::parse_targets(targets) {
            Ok(parsed) => println!("CIDR 格式有效，共 {} 项。未提交报备。", parsed.len()),
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::FAILURE;
            }
        },
        [cmd] if cmd == "--version" => println!("outpost-client {}", env!("CARGO_PKG_VERSION")),
        _ => {
            eprintln!(
                "Usage: outpost-client check <CIDR,...> | lab <mac|arch> <IP:port> | lab-tun <mac|arch> <IP:port> <vm-public-key> | --version"
            );
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
