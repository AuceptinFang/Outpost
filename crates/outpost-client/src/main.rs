//! Local control CLI and report target validation.
mod cli;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, targets] if cmd == "check" => match outpost_protocol::parse_targets(targets) {
            Ok(parsed) => println!(
                "格式有效，共 {} 项。域名在提交时解析，未提交报备。",
                parsed.len()
            ),
            Err(message) => {
                eprintln!("{message}");
                return ExitCode::FAILURE;
            }
        },
        [cmd] if cmd == "--version" => println!("outpost-client {}", env!("CARGO_PKG_VERSION")),
        [cmd] if cmd == "--help" || cmd == "-h" => println!("{}", cli::HELP),
        _ => {
            if let Err(err) = cli::run(args) {
                eprintln!("{err:#}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}
