use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

use crate::{control, fuzzy, hook, ownhost, scan, shell, util};

/// JSON-lines differential test RPC (`whoami-guard --eval-rpc`).
/// Reads one JSON request per line from stdin, writes one JSON response per line to stdout.
pub fn run() -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line in stdin.lock().lines() {
        let Ok(l) = line else { break };
        if l.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&l) {
            Ok(req) => dispatch(&req),
            Err(e) => json!({"error": e.to_string()}),
        };
        if writeln!(out, "{}", resp).is_err() || out.flush().is_err() {
            break;
        }
    }
    0
}

fn dispatch(req: &Value) -> Value {
    let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
    match op {
        "shell_parse" => {
            let line = req.get("line").and_then(|v| v.as_str()).unwrap_or("");
            match shell::parse(line) {
                Ok(pipes) => json!({"ok": pipes}),
                Err(e) => json!({"unparsed": e.0}),
            }
        }
        "shell_words" => {
            let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
            match shell::words(text) {
                Ok(ws) => json!({"ok": ws}),
                Err(e) => json!({"unparsed": e.0}),
            }
        }
        "shell_runs_stdin" => {
            let line = req.get("line").and_then(|v| v.as_str()).unwrap_or("");
            match shell::parse(line) {
                Ok(pipes) => {
                    let res: Vec<Vec<bool>> = pipes
                        .iter()
                        .map(|p| p.iter().map(shell::runs_stdin).collect())
                        .collect();
                    json!({"ok": res})
                }
                Err(e) => json!({"unparsed": e.0}),
            }
        }
        "is_own" => {
            let host = req.get("host").and_then(|v| v.as_str()).unwrap_or("");
            let extra: Vec<String> = req
                .get("extra")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let inc = req.get("include_builtin").and_then(|v| v.as_bool()).unwrap_or(true);
            json!({"ok": ownhost::is_own(host, &extra, inc)})
        }
        "fuzzy_clean" => {
            let s = req.get("s").and_then(|v| v.as_str()).unwrap_or("");
            json!({"ok": fuzzy::clean(s)})
        }
        "fuzzy_key" => {
            let s = req.get("s").and_then(|v| v.as_str()).unwrap_or("");
            json!({"ok": fuzzy::key(s)})
        }
        "fuzzy_osa" => {
            let a = req.get("a").and_then(|v| v.as_str()).unwrap_or("");
            let b = req.get("b").and_then(|v| v.as_str()).unwrap_or("");
            let limit = req.get("limit").and_then(|v| v.as_u64()).unwrap_or(2) as usize;
            json!({"ok": fuzzy::osa(a, b, limit)})
        }
        "fuzzy_close" => {
            let tk = req.get("tk").and_then(|v| v.as_str()).unwrap_or("");
            let pk = req.get("pk").and_then(|v| v.as_str()).unwrap_or("");
            let inflect = req.get("inflect").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let raw_len = req.get("raw_len").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            json!({"ok": fuzzy::close(tk, pk, inflect, raw_len)})
        }
        "fuzzy_words" => {
            let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
            json!({"ok": fuzzy::words(text)})
        }
        "fuzzy_find_emails" => {
            let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
            json!({"ok": fuzzy::find_emails(text)})
        }
        "fuzzy_hits" => {
            let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let sv = |k: &str| -> Vec<String> {
                req.get(k)
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                    .unwrap_or_default()
            };
            let first_alone = req.get("first_alone").and_then(|v| v.as_bool()).unwrap_or(false);
            json!({"ok": fuzzy::fuzzy_hits(text, &sv("emails"), &sv("names"), first_alone, &sv("extra"), &sv("guessed"))})
        }
        "contact_hits" => {
            let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let alias: Vec<String> = req
                .get("alias")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            json!({"ok": fuzzy::contact_hits(text, &alias)})
        }
        "scan_tool_call" => {
            let tool = req.get("tool_name").and_then(|v| v.as_str()).unwrap_or("");
            let inp = req.get("tool_input").cloned().unwrap_or_else(|| json!({}));
            let ident: scan::Identity = req
                .get("identity")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let strict = req.get("strict").and_then(|v| v.as_bool()).unwrap_or(false);
            let cwd = req.get("cwd").and_then(|v| v.as_str());
            let allow_lb = req
                .get("allow_loopback_curl")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let found = scan::scan_tool_call(tool, &inp, &ident, strict, cwd, allow_lb);
            json!({"ok": found})
        }
        "shell_touches" => {
            let cmd = req.get("cmd").and_then(|v| v.as_str()).unwrap_or("");
            json!({"ok": hook::shell_touches(cmd)})
        }
        "touches_controls" => {
            let ev = req.get("event").cloned().unwrap_or_else(|| json!({}));
            let home = req
                .get("home")
                .and_then(|v| v.as_str())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(util::egress_home);
            json!({"ok": hook::touches_controls(&ev, &home)})
        }
        "ai_author" => {
            let ev = req.get("event").cloned().unwrap_or_else(|| json!({}));
            json!({"ok": hook::ai_author(&ev)})
        }
        "hook_decide" => {
            let ev = req.get("event").cloned().unwrap_or_else(|| json!({}));
            let ident: scan::Identity = req
                .get("identity")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let strict = req.get("strict").and_then(|v| v.as_bool()).unwrap_or(false);
            let home = req
                .get("home")
                .and_then(|v| v.as_str())
                .map(std::path::PathBuf::from)
                .unwrap_or_else(util::egress_home);
            let codex = req.get("codex").and_then(|v| v.as_bool()).unwrap_or(false);
            json!({"ok": hook::decide(&ev, &ident, strict, &home, codex)})
        }
        "control_digest" => {
            let ev = req.get("event").cloned().unwrap_or_else(|| json!({}));
            json!({"ok": control::digest(&ev)})
        }
        "forge_cut" => {
            let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
            json!({"ok": scan::forge_cut(text)})
        }
        "host_allowed" => {
            let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let ah: Vec<String> = req
                .get("allow_hosts")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            json!({"ok": scan::host_allowed(text, &ah)})
        }
        "publishes" => {
            let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
            json!({"ok": scan::publishes(text)})
        }
        _ => json!({"error": format!("unknown op: {}", op)}),
    }
}
