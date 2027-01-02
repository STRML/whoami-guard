use serde_json::json;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::hook::{self, REASON};
use crate::scan::scan_tool_call;

pub fn real_binary(name: &str) -> Option<PathBuf> {
    let shim_dir = env::var("EGRESS_GUARD_SHIM_DIR").unwrap_or_default();
    let shim_resolved = if shim_dir.is_empty() {
        None
    } else {
        fs::canonicalize(&shim_dir).ok().or_else(|| Some(PathBuf::from(&shim_dir)))
    };
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if let Some(ref sd) = shim_resolved {
            let cur_res = fs::canonicalize(&dir).ok().unwrap_or_else(|| dir.clone());
            if &cur_res == sd {
                continue;
            }
        }
        let cand = dir.join(name);
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_executable(p: &Path) -> bool {
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    true
}

pub fn run(args: &[String]) -> i32 {
    if args.is_empty() {
        return 2;
    }
    let tool = &args[0];
    let tool_args = &args[1..];
    let (ident, strict) = hook::load_identity();
    let mut texts: Vec<String> = Vec::with_capacity(args.len());
    texts.push(tool.clone());
    for a in tool_args {
        texts.push(a.clone());
    }
    for (i, a_orig) in tool_args.iter().enumerate() {
        let a_str: String = if a_orig.starts_with("--") && a_orig.contains('=') {
            let (flag, val) = a_orig.split_once('=').unwrap();
            if val.starts_with('@') {
                val.to_string()
            } else if matches!(flag, "--config" | "--post-file" | "--body-file") {
                format!("@{}", val)
            } else {
                String::new()
            }
        } else {
            a_orig.clone()
        };
        let path = if let Some(p) = a_str.strip_prefix('@') {
            p
        } else if matches!(a_str.as_str(), "-K" | "--config" | "--post-file" | "--body-file")
            && i + 1 < tool_args.len()
        {
            tool_args[i + 1].as_str()
        } else {
            ""
        };
        if !path.is_empty() && path != "-" {
            let p = Path::new(path);
            if let Ok(meta) = fs::metadata(p) {
                if meta.is_file() && meta.len() < 2_000_000 {
                    if let Ok(bytes) = fs::read(p) {
                        texts.push(String::from_utf8_lossy(&bytes).into_owned());
                    }
                }
            }
        }
    }

    let found = scan_tool_call(
        "Bash",
        &json!({"command": texts}),
        &ident,
        strict,
        None,
        false,
    );
    if !found.is_empty() {
        let kinds: Vec<String> = found
            .into_iter()
            .map(|f| f.kind)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        hook::log_record(&json!({
            "tool": format!("shim:{}", tool),
            "blocked": true,
            "kinds": kinds,
        }));
        eprintln!("{}", REASON.replace("{kinds}", &kinds.join(", ")));
        return 126;
    }

    let Some(real) = real_binary(tool) else {
        eprintln!("whoami-guard shim: no real {} on PATH", tool);
        return 127;
    };
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = Command::new(&real).args(tool_args).exec();
        eprintln!("whoami-guard shim: exec {}: {}", real.display(), err);
        127
    }
    #[cfg(not(unix))]
    {
        match Command::new(&real).args(tool_args).status() {
            Ok(s) => s.code().unwrap_or(1),
            Err(e) => {
                eprintln!("whoami-guard shim: {}: {}", real.display(), e);
                127
            }
        }
    }
}
