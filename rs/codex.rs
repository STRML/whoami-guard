use regex::Regex;
use serde_json::{json, Value as JsonValue};
use std::collections::HashSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::util::{expanduser, home_dir, random_hex};

pub const COMMAND: &str = "whoami-guard-hook --codex";
pub const MATCHER: &str = "^(Bash|exec_command|shell|apply_patch|mcp__.*)$";
pub const NOTICE: &str = "WARNING: Codex skips new or changed hooks until you trust them in /hooks. Review the command there and restart Codex. Registration alone cannot verify active protection.";

fn guard_cmd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)whoami-guard|egress[-_]guard|run_hook\.py").unwrap())
}

fn check_duplicate_json_keys(text: &str) -> Result<(), String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    parse_json_val(text, bytes, &mut i, 0)
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

fn parse_json_str(s: &str, b: &[u8], i: &mut usize) -> Result<String, String> {
    if *i >= b.len() || b[*i] != b'"' {
        return Err("Invalid JSON".to_string());
    }
    let start = *i;
    *i += 1;
    while *i < b.len() {
        if b[*i] == b'\\' {
            *i += 2;
        } else if b[*i] == b'"' {
            *i += 1;
            return serde_json::from_str::<String>(&s[start..*i]).map_err(|e| e.to_string());
        } else {
            *i += 1;
        }
    }
    Err("Unterminated JSON string".to_string())
}

fn parse_json_val(s: &str, b: &[u8], i: &mut usize, depth: usize) -> Result<(), String> {
    if depth > 256 {
        return Err("JSON nested too deep".to_string());
    }
    skip_ws(b, i);
    if *i >= b.len() {
        return Err("Unexpected EOF".to_string());
    }
    match b[*i] {
        b'{' => {
            *i += 1;
            let mut keys: HashSet<String> = HashSet::new();
            skip_ws(b, i);
            if *i < b.len() && b[*i] == b'}' {
                *i += 1;
                return Ok(());
            }
            loop {
                skip_ws(b, i);
                let k = parse_json_str(s, b, i)?;
                if !keys.insert(k) {
                    return Err("Duplicate JSON key".to_string());
                }
                skip_ws(b, i);
                if *i >= b.len() || b[*i] != b':' {
                    return Err("Expected ':'".to_string());
                }
                *i += 1;
                parse_json_val(s, b, i, depth + 1)?;
                skip_ws(b, i);
                if *i < b.len() && b[*i] == b',' {
                    *i += 1;
                    continue;
                }
                if *i < b.len() && b[*i] == b'}' {
                    *i += 1;
                    return Ok(());
                }
                return Err("Expected ',' or '}'".to_string());
            }
        }
        b'[' => {
            *i += 1;
            skip_ws(b, i);
            if *i < b.len() && b[*i] == b']' {
                *i += 1;
                return Ok(());
            }
            loop {
                parse_json_val(s, b, i, depth + 1)?;
                skip_ws(b, i);
                if *i < b.len() && b[*i] == b',' {
                    *i += 1;
                    continue;
                }
                if *i < b.len() && b[*i] == b']' {
                    *i += 1;
                    return Ok(());
                }
                return Err("Expected ',' or ']'".to_string());
            }
        }
        b'"' => {
            parse_json_str(s, b, i)?;
            Ok(())
        }
        _ => {
            while *i < b.len() && !matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']') {
                *i += 1;
            }
            Ok(())
        }
    }
}

fn parse_config(path: &Path, raw: &[u8]) -> Result<JsonValue, String> {
    let text = std::str::from_utf8(raw).map_err(|e| e.to_string())?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if path.extension().and_then(|e| e.to_str()) == Some("toml") {
        let tv: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
        serde_json::to_value(tv).map_err(|e| e.to_string())
    } else {
        check_duplicate_json_keys(text)?;
        serde_json::from_str(text).map_err(|e| e.to_string())
    }
}

fn executable_pat(name: &str, absolute: bool) -> String {
    let prefix = r"(?:[A-Za-z]:)?[/\\]";
    let bare = if absolute {
        String::new()
    } else {
        format!("{}|", name)
    };
    format!(
        r#"(?:{bare}{prefix}(?:[^\s'"]*[/\\])?{name}|"{prefix}(?:[^"]*[/\\])?{name}"|'{prefix}(?:[^']*[/\\])?{name}')"#
    )
}

fn upgrade_cmd(cmd: &str) -> Result<String, String> {
    if cmd.chars().any(|c| matches!(c, ';' | '&' | '|' | '<' | '>' | '$' | '`' | '\r' | '\n')) {
        return Err("Review this custom hook manually".to_string());
    }
    static UPGRADE_RE: OnceLock<Regex> = OnceLock::new();
    let re = UPGRADE_RE.get_or_init(|| {
        let hook = executable_pat(r"whoami-guard-hook(?:\.exe)?", false);
        let python = executable_pat(r"python(?:3(?:\.\d+)?)?(?:\.exe)?", false);
        let launcher = executable_pat(r"run_hook\.py", true);
        let uvx = r"uvx --from whoami-guard(?:==\d+(?:\.\d+)*)? whoami-guard-hook";
        Regex::new(&format!(
            r"^(?:{hook}|{uvx}|{python} -I (?:-m egress_guard\.hook|{launcher}))(?: --codex)?$"
        ))
        .unwrap()
    });
    if !re.is_match(cmd) {
        return Err("Custom hook command. Add --codex manually and review it in /hooks".to_string());
    }
    if cmd.contains("whoami-guard==") || cmd.contains('/') || cmd.contains('\\') {
        println!("Version note: pinned packages and local launchers retain their own code. Upgrade separately.");
    }
    if cmd.ends_with(" --codex") {
        Ok(cmd.to_string())
    } else {
        Ok(format!("{} --codex", cmd))
    }
}

fn toml_edit(raw: &[u8], old: Option<&str>, target: &JsonValue) -> Result<Vec<u8>, String> {
    let eol = if raw.windows(2).any(|w| w == b"\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    if old.is_none() {
        let block = [
            "[[hooks.PreToolUse]]",
            &format!("matcher = \"{}\"", MATCHER),
            "[[hooks.PreToolUse.hooks]]",
            "type = \"command\"",
            &format!("command = \"{}\"", COMMAND),
            "",
        ];
        let mut out = raw.to_vec();
        out.extend_from_slice(eol.as_bytes());
        out.extend_from_slice(block.join(eol).as_bytes());
        return Ok(out);
    }
    let text = std::str::from_utf8(raw).map_err(|e| e.to_string())?;
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let line_no_nl = line.trim_end_matches(['\r', '\n']);
        let trimmed_start = line_no_nl.trim_start_matches([' ', '\t']);
        if let Some(after_cmd) = trimmed_start.strip_prefix("command") {
            let after_ws = after_cmd.trim_start_matches([' ', '\t']);
            if let Some(after_eq) = after_ws.strip_prefix('=') {
                let after_eq_ws = after_eq.trim_start_matches([' ', '\t']);
                if let Some(q) = after_eq_ws.chars().next().filter(|&c| c == '"' || c == '\'') {
                    let quote_start_in_line = line_no_nl.len() - after_eq_ws.len();
                    if let Some(rel_end) = after_eq_ws[1..].find(q) {
                        let quote_end_in_line = quote_start_in_line + 1 + rel_end;
                        let trailing = line_no_nl[quote_end_in_line + 1..].trim_start_matches([' ', '\t']);
                        if trailing.is_empty() || trailing.starts_with('#') {
                            let pos = offset + quote_end_in_line;
                            let mut candidate = Vec::with_capacity(raw.len() + 8);
                            candidate.extend_from_slice(&raw[..pos]);
                            candidate.extend_from_slice(b" --codex");
                            candidate.extend_from_slice(&raw[pos..]);
                            if let Ok(parsed) = parse_config(Path::new("config.toml"), &candidate) {
                                if &parsed == target {
                                    return Ok(candidate);
                                }
                            }
                        }
                    }
                }
            }
        }
        offset += line.len();
    }
    Err("Cannot safely update this TOML form. Add --codex manually".to_string())
}

struct MatchRef {
    file_idx: usize,
    group_idx: usize,
    entry_idx: usize,
}

fn find_matches(config: &JsonValue, file_idx: usize) -> Result<Vec<MatchRef>, String> {
    let mut out = Vec::new();
    let Some(groups) = config
        .get("hooks")
        .and_then(|h| h.get("PreToolUse"))
        .and_then(|p| p.as_array())
    else {
        return Ok(out);
    };
    for (gi, group) in groups.iter().enumerate() {
        let Some(entries) = group.get("hooks").and_then(|h| h.as_array()) else {
            continue;
        };
        for (ei, entry) in entries.iter().enumerate() {
            let cmd = match entry.get("command") {
                None => "",
                Some(JsonValue::String(s)) => s.as_str(),
                Some(_) => return Err("Unsupported command format".to_string()),
            };
            if guard_cmd_re().is_match(cmd) {
                out.push(MatchRef {
                    file_idx,
                    group_idx: gi,
                    entry_idx: ei,
                });
            }
        }
    }
    Ok(out)
}

pub fn plan(home: &Path) -> Result<Option<(PathBuf, Option<Vec<u8>>, Vec<u8>)>, String> {
    let toml_path = home.join("config.toml");
    let js_path = home.join("hooks.json");
    let paths = [toml_path.clone(), js_path.clone()];
    let mut raws: Vec<Option<Vec<u8>>> = Vec::new();
    let mut configs: Vec<JsonValue> = Vec::new();
    let mut matches: Vec<MatchRef> = Vec::new();

    for (idx, p) in paths.iter().enumerate() {
        if fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err("Review symlinked configuration manually".to_string());
        }
        let raw = if p.exists() {
            Some(fs::read(p).map_err(|e| e.to_string())?)
        } else {
            None
        };
        let cfg = match &raw {
            Some(bytes) => parse_config(p, bytes)?,
            None => json!({}),
        };
        matches.extend(find_matches(&cfg, idx)?);
        raws.push(raw);
        configs.push(cfg);
    }

    if configs[0]
        .get("features")
        .and_then(|f| f.get("hooks"))
        .and_then(|v| v.as_bool())
        == Some(false)
    {
        return Err("Codex hooks are disabled in config.toml".to_string());
    }
    if matches.len() > 1 {
        return Err("Duplicate guard registrations. Keep one PreToolUse command".to_string());
    }

    let mut old: Option<String> = None;
    let target_idx: usize;
    if let Some(m) = matches.first() {
        target_idx = m.file_idx;
        let group = &configs[target_idx]["hooks"]["PreToolUse"][m.group_idx];
        let entry = &group["hooks"][m.entry_idx];
        let matcher = group.get("matcher").and_then(|v| v.as_str()).unwrap_or("");
        let typ = entry.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let is_async = entry.get("async").and_then(|v| v.as_bool()).unwrap_or(false);
        let group_disabled = group.get("enabled").and_then(|v| v.as_bool()) == Some(false);
        let entry_disabled = entry.get("enabled").and_then(|v| v.as_bool()) == Some(false);
        if !matches!(matcher, "" | "*" | ".*" | MATCHER)
            || typ != "command"
            || is_async
            || group_disabled
            || entry_disabled
        {
            return Err("Review the guard matcher and command settings manually".to_string());
        }
        let old_cmd = entry["command"].as_str().unwrap_or("").to_string();
        let new_cmd = upgrade_cmd(&old_cmd)?;
        if new_cmd == old_cmd {
            return Ok(None);
        }
        configs[target_idx]["hooks"]["PreToolUse"][m.group_idx]["hooks"][m.entry_idx]["command"] =
            JsonValue::String(new_cmd);
        old = Some(old_cmd);
    } else {
        let toml_has_pre = configs[0]
            .get("hooks")
            .and_then(|h| h.get("PreToolUse"))
            .and_then(|a| a.as_array())
            .is_some_and(|a| !a.is_empty());
        target_idx = if raws[1].is_some() && !toml_has_pre { 1 } else { 0 };
        let cfg = &mut configs[target_idx];
        if !cfg.is_object() {
            *cfg = json!({});
        }
        let obj = cfg.as_object_mut().unwrap();
        let hooks = obj.entry("hooks").or_insert_with(|| json!({}));
        if !hooks.is_object() {
            *hooks = json!({});
        }
        let pre = hooks
            .as_object_mut()
            .unwrap()
            .entry("PreToolUse")
            .or_insert_with(|| json!([]));
        if let Some(arr) = pre.as_array_mut() {
            arr.push(json!({
                "matcher": MATCHER,
                "hooks": [{"type": "command", "command": COMMAND}]
            }));
        }
    }

    let path = paths[target_idx].clone();
    let raw = raws[target_idx].clone();
    let target = &configs[target_idx];
    let updated = if target_idx == 0 {
        toml_edit(raw.as_deref().unwrap_or(b""), old.as_deref(), target)?
    } else {
        let mut s = serde_json::to_string_pretty(target).map_err(|e| e.to_string())?;
        s.push('\n');
        s.into_bytes()
    };
    if &parse_config(&path, &updated)? != target {
        return Err("Configuration validation failed".to_string());
    }
    Ok(Some((path, raw, updated)))
}

fn write_change(path: &Path, raw: Option<&[u8]>, updated: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut db = fs::DirBuilder::new();
            db.recursive(true).mode(0o700);
            db.create(parent).map_err(|e| e.to_string())?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(".wg-codex-{}.tmp", random_hex(8)));
    let write_res = (|| -> Result<(), String> {
        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)
                .map_err(|e| e.to_string())?;
            f.write_all(updated).map_err(|e| e.to_string())?;
        }
        if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err("Configuration changed, run again".to_string());
        }
        let current = if path.exists() {
            Some(fs::read(path).map_err(|e| e.to_string())?)
        } else {
            None
        };
        if current.as_deref() != raw {
            return Err("Configuration changed, run again".to_string());
        }
        if let Some(orig) = raw {
            let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("config");
            let backup = parent.join(format!("{}.{}.bak", fname, random_hex(6)));
            fs::write(&backup, orig).map_err(|e| e.to_string())?;
            if let Err(e) = fs::rename(&tmp, path) {
                let _ = fs::remove_file(&backup);
                return Err(e.to_string());
            }
            println!("Backup: {}", backup.display());
        } else {
            match fs::hard_link(&tmp, path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(e.to_string());
                }
                Err(_) => {
                    let mut opts = OpenOptions::new();
                    opts.create_new(true).write(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let mut f = opts.open(path).map_err(|e| e.to_string())?;
                    f.write_all(updated).map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    })();
    let _ = fs::remove_file(&tmp);
    write_res
}

pub fn run(args: &[String]) -> i32 {
    let mut check = false;
    for a in args {
        match a.as_str() {
            "--check" => check = true,
            "-h" | "--help" => {
                println!("usage: whoami-guard-codex [--check]");
                return 0;
            }
            other => {
                eprintln!("usage: whoami-guard-codex [--check]\nerror: unrecognized argument: {}", other);
                return 2;
            }
        }
    }
    let home = match env::var("CODEX_HOME") {
        Ok(v) if !v.is_empty() => expanduser(&v),
        _ => home_dir().join(".codex"),
    };
    if !home.is_absolute() {
        eprintln!("Cannot configure Codex: CODEX_HOME must be absolute");
        return 2;
    }
    match plan(&home) {
        Ok(change) => {
            println!("{}", NOTICE);
            match change {
                Some((path, raw, updated)) => {
                    if check {
                        println!("Missing or outdated registration. Run whoami-guard-codex, then open /hooks.");
                        return 1;
                    }
                    if let Err(e) = write_change(&path, raw.as_deref(), &updated) {
                        eprintln!("Cannot configure Codex: {}", e);
                        return 2;
                    }
                    println!("Updated {}", path.display());
                    0
                }
                None => {
                    println!("Codex PreToolUse registration includes --codex.");
                    0
                }
            }
        }
        Err(e) => {
            eprintln!("Cannot configure Codex: {}", e);
            2
        }
    }
}
