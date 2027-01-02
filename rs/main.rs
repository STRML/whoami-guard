use std::env;
use std::path::Path;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    let argv0 = args.first().map(|s| s.as_str()).unwrap_or("whoami-guard");
    let stem = Path::new(argv0)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("whoami-guard")
        .to_ascii_lowercase();
    let rest = if args.len() > 1 { &args[1..] } else { &[] };

    let code = match stem.as_str() {
        "whoami-guard-allow" => whoami_guard::allow::run(rest),
        "whoami-guard-codex" => whoami_guard::codex::run(rest),
        "whoami-guard-shim" => whoami_guard::shim::run(rest),
        "whoami-guard-hook" => {
            if rest.first().map(|s| s.as_str()) == Some("allow") {
                whoami_guard::allow::run(&rest[1..])
            } else {
                whoami_guard::hook::run(rest)
            }
        }
        _ => match rest.first().map(|s| s.as_str()) {
            Some("hook") => whoami_guard::hook::run(&rest[1..]),
            Some("allow") => whoami_guard::allow::run(&rest[1..]),
            Some("codex") => whoami_guard::codex::run(&rest[1..]),
            Some("shim") => whoami_guard::shim::run(&rest[1..]),
            Some("--eval-rpc") => whoami_guard::eval_rpc::run(),
            Some("--version") | Some("-V") => {
                println!("whoami-guard {}", whoami_guard::version());
                0
            }
            _ => whoami_guard::hook::run(rest),
        },
    };
    process::exit(code);
}
