use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Instant, UNIX_EPOCH};

use crate::control;
use crate::ownhost::ssh_aliases;
use crate::scan::{
    self, Finding, Identity, ASK_KINDS, FUZZY_MAX, SHELL_TOOLS,
};
use crate::shell::{self, Stage};
use crate::util::{
    egress_home, expanduser, expanduser_str, hex_decode, hmac_sha256_hex, home_dir,
    path_join_str, py_json_dumps_sorted, random_hex, shlex_join, unix_now,
};

pub const APPROVALS: &str = "approvals.json";
pub const EPOCH_KEY: &str = "_approvals_epoch";
pub const EPOCH_BROKEN: &str = "\0unreadable";
pub const APPROVAL_HOURS: f64 = 2.0;
pub const PENDING_TTL: f64 = 7200.0;
pub const MAX_PENDING: usize = 50;
pub const MAX_APPROVED: usize = 500;
pub const MAX_HOSTS: usize = 12;
pub const MAX_MSG_FILE: usize = 65536;
pub const MAX_MSG_FILES: usize = 50;
const CACHE_VERSION: u64 = 2;

pub const SESSION_ENV_VARS: &[&str] = &[
    "CLAUDE_SESSION_ID",
    "ANTIGRAVITY_CONVERSATION_ID",
    "AGY_CONVERSATION_ID",
    "CODEX_THREAD_ID",
    "CODEX_SESSION_ID",
];

pub const REASON: &str = "whoami-guard blocked this call: it would send the user's own {kinds} to an outside service. Personal data from your context (account e-mail, name) must never go into requests, headers, URLs or bodies, even when a site asks for contact details. Use a generic identifier without personal data (for example 'User-Agent: research-script/1.0'), or stop and ask the user whether and what to send.";

pub const ASK_REASON: &str = "whoami-guard: this call may send personal data to an outside service ({kinds}: a look-alike form of the user's identity, or an e-mail address in a User-Agent / From / contact field). Approve only if you meant to send it. Agents: do not put any e-mail address in a User-Agent or contact header unless the user listed it in allow_emails; use a generic identifier instead.";

pub const SELF_REASON: &str = "whoami-guard blocked this control operation. A conversational yes does not grant an exception. ";

pub const AI_AUTHOR_REASON: &str = "whoami-guard: this commit names an AI agent as its author or co-author ({what}). The user is the only author: remove the `Co-authored-by:` line / the AI author address and commit again. Disclose AI use in the PR description where the project asks for it, not in the commit.";

const NOT_NAME_WORDS: &[&str] = &[
    "desktop", "laptop", "pc", "user", "admin", "administrator", "home", "work", "dev", "build",
];
const ROLE_WORDS: &[&str] = &[
    "desktop", "laptop", "pc", "user", "admin", "administrator", "home", "work", "dev", "build",
    "info", "support", "contact", "contacts", "hello", "hi", "team", "office", "help", "helpdesk",
    "sales", "billing", "accounts", "account", "admins", "noreply", "no", "reply", "donotreply",
    "mail", "email", "service", "services", "news", "newsletter", "jobs", "careers", "hr",
    "marketing", "press", "media", "legal", "privacy", "security", "abuse", "postmaster",
    "webmaster", "hostmaster", "root", "system", "sys", "ops", "devops", "it", "tech", "test",
    "bot", "bots", "alerts", "notifications", "feedback", "orders", "shop", "store", "kontakt",
    "biuro", "pomoc", "obsluga", "sklep", "zamowienia", "faktury",
];
const EXTRA_READERS: &[&str] = &[
    "printf", "which", "where", "type", "less", "more", "dir", "find", "git", "get-content", "gc",
    "select-string", "sls", "get-childitem", "gci", "test-path", "jq", "sort", "uniq", "xxd",
    "sed", "[[",
];
const GIT_VALUES: &[&str] = &[
    "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--attr-source",
];
const GIT_RUNS: &[&str] = &["config", "bisect", "filter-branch", "submodule"];
const BOARD_VERBS: &[&str] = &["send", "notes", "state", "queens"];
const SHOW_OPTIONS: &[&str] = &["--list", "--help", "-h"];
const INERT_KEYS: &[&str] = &["description", "justification"];
const GH_REMEMBER: &[&str] = &[
    "issue", "pr", "api", "repo", "gist", "release", "search", "label", "workflow", "run",
    "discussion", "project",
];

fn is_reader(prog: &str) -> bool {
    shell::PURE_READERS.contains(&prog) || EXTRA_READERS.contains(&prog)
}

pub fn num_val(v: Option<&Value>) -> f64 {
    let f = match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    };
    if f.is_finite() { f } else { 0.0 }
}

fn str_vec(val: Option<&Value>) -> Vec<String> {
    match val.and_then(|v| v.as_array()) {
        Some(arr) => arr
            .iter()
            .filter_map(|x| match x {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        None => Vec::new(),
    }
}

fn only_str_vec(val: Option<&Value>) -> Vec<String> {
    match val.and_then(|v| v.as_array()) {
        Some(arr) => arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        None => Vec::new(),
    }
}

fn git_config_global(key: &str) -> String {
    Command::new("git")
        .args(["config", "--global", key])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn claude_email() -> String {
    let p = home_dir().join(".claude.json");
    let Ok(text) = fs::read_to_string(&p) else {
        return String::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return String::new();
    };
    v.get("oauthAccount")
        .and_then(|o| o.get("emailAddress"))
        .and_then(|e| e.as_str())
        .unwrap_or("")
        .to_string()
}

fn placeholder_email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:noreply\.github\.com|@(?:[\w-]+\.)*example\.(?:com|org|net)|\.(?:example|invalid|test|localhost|local)$)",
        )
        .unwrap()
    })
}

pub fn name_from_email(email: &str) -> String {
    let local = email
        .split('@')
        .next()
        .unwrap_or("")
        .split('+')
        .next()
        .unwrap_or("");
    let parts: Vec<String> = local
        .split(['.', '_', '-'])
        .map(|p| p.trim_end_matches(|c: char| c.is_ascii_digit()).to_string())
        .collect();
    if parts.len() == 2
        && parts.iter().all(|p| {
            p.chars().count() >= 2
                && p.chars().all(|c| c.is_alphabetic())
                && !ROLE_WORDS.contains(&p.to_lowercase().as_str())
        })
    {
        return parts
            .iter()
            .map(|p| {
                let mut chars = p.chars();
                match chars.next() {
                    Some(first) => {
                        let up: String = first.to_uppercase().collect();
                        let rest: String = chars.as_str().to_lowercase();
                        format!("{}{}", up, rest)
                    }
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
    }
    String::new()
}

fn autodetect(home: &Path) -> Value {
    let cache = home.join("autodetect.cache.json");
    if let Ok(meta) = fs::metadata(&cache) {
        if let Ok(modified) = meta.modified() {
            if let Ok(secs) = modified.duration_since(UNIX_EPOCH) {
                if unix_now() - secs.as_secs_f64() < 86400.0 {
                    if let Ok(text) = fs::read_to_string(&cache) {
                        if let Ok(cached) = serde_json::from_str::<Value>(&text) {
                            if cached.get("v").and_then(|v| v.as_u64()) == Some(CACHE_VERSION) {
                                return cached;
                            }
                        }
                    }
                }
            }
        }
    }

    let mut emails: Vec<String> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut extra: Vec<String> = Vec::new();
    let mut derived_names: Vec<String> = Vec::new();

    for e in [git_config_global("user.email"), claude_email()] {
        if !e.is_empty()
            && e.contains('@')
            && !emails.contains(&e)
            && !placeholder_email_re().is_match(&e)
        {
            emails.push(e);
        }
    }
    let raw = git_config_global("user.name")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let n = raw
        .split_whitespace()
        .filter(|w| !NOT_NAME_WORDS.contains(&w.to_lowercase().as_str()))
        .collect::<Vec<_>>()
        .join(" ");
    if n.contains(' ') {
        names.push(n.clone());
    }
    if raw.contains(' ') && raw != n && !n.is_empty() {
        extra.push(raw);
    }
    for e in &emails {
        let d = name_from_email(e);
        if !d.is_empty() && !names.contains(&d) && !derived_names.contains(&d) {
            derived_names.push(d);
        }
    }
    let out = json!({
        "v": CACHE_VERSION,
        "emails": emails,
        "names": names,
        "extra": extra,
        "derived_names": derived_names,
    });
    if fs::create_dir_all(home).is_ok() {
        let _ = fs::write(&cache, out.to_string());
    }
    out
}

pub fn load_identity_from(home: &Path) -> Result<(Identity, bool), String> {
    let f = home.join("identity.json");
    let cfg: Map<String, Value> = if f.exists() {
        let text = fs::read_to_string(&f).map_err(|e| e.to_string())?;
        match serde_json::from_str::<Value>(&text).map_err(|e| e.to_string())? {
            Value::Object(m) => m,
            _ => return Err("identity.json must be an object".to_string()),
        }
    } else {
        Map::new()
    };

    let mut own_hosts = only_str_vec(cfg.get("own_hosts"));
    own_hosts.extend(ssh_aliases());

    let mut allow_emails = only_str_vec(cfg.get("allow_emails"));
    allow_emails.extend(only_str_vec(cfg.get("contact_alias")));

    let mut ident = Identity {
        emails: only_str_vec(cfg.get("emails")),
        names: only_str_vec(cfg.get("names")),
        extra: only_str_vec(cfg.get("extra")),
        derived_names: Vec::new(),
        allow_hosts: only_str_vec(cfg.get("allow_hosts")),
        own_hosts,
        ignore: only_str_vec(cfg.get("ignore")),
        fuzzy: cfg
            .get("fuzzy")
            .and_then(|v| v.as_str())
            .unwrap_or("ask")
            .to_string(),
        contact_fields: cfg
            .get("contact_fields")
            .and_then(|v| v.as_str())
            .unwrap_or("ask")
            .to_string(),
        allow_emails,
        first_alone: cfg
            .get("first_alone")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    };

    let do_auto = cfg
        .get("autodetect")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    if do_auto {
        let found = autodetect(home);
        for e in only_str_vec(found.get("emails")) {
            if !ident.emails.contains(&e) {
                ident.emails.push(e);
            }
        }
        for n in only_str_vec(found.get("names")) {
            if !ident.names.contains(&n) {
                ident.names.push(n);
            }
        }
        for x in only_str_vec(found.get("extra")) {
            if !ident.extra.contains(&x) {
                ident.extra.push(x);
            }
        }
        for n in only_str_vec(found.get("derived_names")) {
            if !ident.names.contains(&n) && !ident.derived_names.contains(&n) {
                ident.derived_names.push(n);
            }
        }
    }
    let strict = cfg.get("strict").and_then(|v| v.as_bool()).unwrap_or(false);
    Ok((ident, strict))
}

pub fn load_identity() -> (Identity, bool) {
    load_identity_from(&egress_home()).unwrap_or_else(|_| (Identity::default(), false))
}

// ---------- Self-protection / controls ----------

fn ctrl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)whoami-guard-allow|egress_guard[./\\]allow|\.egress-guard|run_hook\.py|whoami-guard-hook|whoami-guard-codex|egress_guard[./\\](?:hook|codex)|egress_guard\s+import\s+(?:hook|codex)|\.claude[/\\]+settings(?:\.local)?\.json|\.codex[/\\]+(?:config\.toml|hooks\.json)|\.gemini[/\\]+(?:antigravity[^/\\]*|config)[/\\]+(?:settings|hooks)\.json|\.claude[/\\]+plugins\b|(?:~|\$HOME|\$env:USERPROFILE|%USERPROFILE%)[/\\]+\.claude[/\\]*(?:[\s'\x22;&|)]|$)|\bplugins?\s+(?:marketplace\s+)?(?:disable|uninstall|remove|rm)\b[^;&|\n]*whoami-guard",
        )
        .unwrap()
    })
}

fn plugin_files_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)[/\\]\.claude[/\\]plugins(?:[/\\]|$)").unwrap())
}

fn plugin_state_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#""(whoami-guard@[^"]*)"\s*:\s*(\w+)"#).unwrap())
}

fn assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[\s;&|(]|\$env:)EGRESS_GUARD_\w+\s*=|\b(?:setx|set)\s+EGRESS_GUARD_\w+").unwrap()
    })
}

fn rebinds_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b(?:thebees|alias|function|hash|enable|eval|source|exec|PATH|BASH_ENV)\b").unwrap()
    })
}

fn mark_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)whoami-guard|egress_guard|egress-guard").unwrap())
}

fn settings_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)[/\\]\.claude[/\\]settings(?:\.local)?\.json$|[/\\]\.codex[/\\](?:config\.toml|hooks\.json)$|[/\\]\.gemini[/\\](?:antigravity[^/\\]*|config)[/\\](?:settings|hooks)\.json$",
        )
        .unwrap()
    })
}

fn strip_quoting(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let b = t.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            if i + 1 < b.len() && b[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < b.len() && b[i + 1] == b'\r' && b[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if b[i] == b'\'' || b[i] == b'"' {
            i += 1;
            continue;
        }
        let ch = t[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn names_pat(pat: &Regex, texts: &[&str]) -> bool {
    for &t in texts {
        if pat.is_match(t) {
            return true;
        }
        if t.contains('\'') || t.contains('"') || t.contains('\\') {
            if pat.is_match(&strip_quoting(t)) {
                return true;
            }
        }
    }
    false
}

fn sed_read_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let addr = r"(?:\d+|\$|/(?:\\.|[^/\\\n])*/I?)";
        let cmd = format!(r"(?:{addr}(?:\s*,\s*{addr})?\s*)?(?:!\s*)?[pdqn=]");
        Regex::new(&format!(r"^\s*{cmd}(?:[ \t]*[;\n]\s*{cmd})*\s*(?:;\s*)?$")).unwrap()
    })
}

fn sed_touches(stage: &Stage, guarded: &Regex) -> bool {
    let mut scripts: Vec<String> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut inplace = false;
    let mut given = false;
    let mut rest = false;
    let mut from_file = false;
    let mut take = '\0';

    for x in &stage.command()[1..] {
        if take != '\0' {
            if take == 'e' {
                scripts.push(x.clone());
            } else if take == 'f' {
                from_file = true;
            }
            if matches!(take, 'e' | 'f') {
                given = true;
            }
            take = '\0';
        } else if rest || !x.starts_with('-') || x == "-" {
            files.push(x.clone());
        } else if x == "--" {
            rest = true;
        } else if let Some(long) = x.strip_prefix("--") {
            let (name, eq, val) = match long.split_once('=') {
                Some((n, v)) => (n, true, v),
                None => (long, false, ""),
            };
            let kind = if !name.is_empty() && "in-place".starts_with(name) {
                'i'
            } else if !name.is_empty() && "expression".starts_with(name) {
                'e'
            } else if name.len() > 1 && "file".starts_with(name) {
                'f'
            } else if !name.is_empty() && "line-length".starts_with(name) {
                'l'
            } else {
                '\0'
            };
            if kind == 'i' {
                inplace = true;
            } else if kind != '\0' && !eq {
                take = kind;
            } else if matches!(kind, 'e' | 'f') {
                given = true;
                if kind == 'e' {
                    scripts.push(val.to_string());
                }
                if kind == 'f' {
                    from_file = true;
                }
            }
        } else {
            let flags = &x[1..];
            for (k, c) in flags.char_indices() {
                if c == 'i' {
                    inplace = true;
                    break;
                }
                if matches!(c, 'e' | 'f' | 'l') {
                    let val = &flags[k + 1..];
                    if val.is_empty() {
                        take = c;
                    } else if c != 'l' {
                        given = true;
                        if c == 'e' {
                            scripts.push(val.to_string());
                        }
                        if c == 'f' {
                            from_file = true;
                        }
                    }
                    break;
                }
            }
        }
    }
    if take != '\0' {
        return true;
    }
    if !given && !files.is_empty() {
        scripts.push(files.remove(0));
    }
    for sc in &scripts {
        if names_pat(guarded, &[sc.as_str()])
            && !(scan::is_sed_plain_sub(sc, false) || sed_read_re().is_match(sc))
        {
            return true;
        }
    }
    if inplace {
        let frefs: Vec<&str> = files.iter().map(|s| s.as_str()).collect();
        if names_pat(guarded, &frefs) {
            return true;
        }
    }
    if from_file {
        let brefs: Vec<&str> = stage.bodies.iter().map(|s| s.as_str()).collect();
        if names_pat(guarded, &brefs) {
            return true;
        }
    }
    false
}

fn git_acts(args: &[String]) -> bool {
    let mut k = 0;
    while k < args.len() && args[k].starts_with('-') {
        if args[k].starts_with("-c") || args[k].starts_with("--config-env") {
            return true;
        }
        k += if GIT_VALUES.contains(&args[k].as_str()) { 2 } else { 1 };
    }
    let verb = args.get(k).map(|s| s.as_str()).unwrap_or("");
    if GIT_RUNS.contains(&verb) {
        return true;
    }
    for a in args.get(k + 1..).unwrap_or(&[]) {
        let p2: String = a.chars().take(2).collect();
        if matches!(
            (verb, p2.as_str()),
            ("archive", "-o")
                | ("format-patch", "-o")
                | ("grep", "-O")
                | ("rebase", "-x")
                | ("difftool", "-x")
        ) {
            return true;
        }
    }
    false
}

fn writes_second(args: &[String], values: &[&str]) -> bool {
    let mut operands = 0usize;
    let mut prev = "";
    for a in args {
        if !values.contains(&prev) && (a == "-" || !a.starts_with('-')) {
            operands += 1;
        }
        prev = a.as_str();
    }
    operands > 1
}

fn acting_option_matches(name: &str, arg: &str) -> bool {
    static FIND_RE: OnceLock<Regex> = OnceLock::new();
    static GIT_RE: OnceLock<Regex> = OnceLock::new();
    static RG_RE: OnceLock<Regex> = OnceLock::new();
    static SORT_RE: OnceLock<Regex> = OnceLock::new();
    static XXD_RE: OnceLock<Regex> = OnceLock::new();
    static LESS_RE: OnceLock<Regex> = OnceLock::new();
    match name {
        "find" => FIND_RE
            .get_or_init(|| Regex::new(r"^-(?:delete|exec|ok|fprint|fls)").unwrap())
            .is_match(arg),
        "git" => GIT_RE
            .get_or_init(|| Regex::new(r"^--(?:ou|exec|ext|upload-|receive-|open-)").unwrap())
            .is_match(arg),
        "rg" => RG_RE
            .get_or_init(|| Regex::new(r"^--(?:pre(?:=|$)|hostname-bin)").unwrap())
            .is_match(arg),
        "sort" => SORT_RE
            .get_or_init(|| Regex::new(r"^(?:-[a-zA-Z]*o|--(?:o|co))").unwrap())
            .is_match(arg),
        "xxd" => XXD_RE
            .get_or_init(|| Regex::new(r"^--?r").unwrap())
            .is_match(arg),
        "less" | "more" => LESS_RE
            .get_or_init(|| Regex::new(r"^(?:\+|-\w*[oO]|--(?:log|LOG))").unwrap())
            .is_match(arg),
        _ => false,
    }
}

fn built_option_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:\$?\{[^}]*-|-[^=]*[{$`])").unwrap())
}

fn subscript_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\w)}`]\[") .unwrap())
}

fn acts(stage: &Stage, guarded: &Regex) -> bool {
    let name = stage.program();
    let args = &stage.command()[1..];
    if name == "sed" {
        return sed_touches(stage, guarded);
    }
    if matches!(name.as_str(), "test" | "[" | "[[" | "printf") {
        if args.iter().any(|a| subscript_re().is_match(a)) {
            return true;
        }
        return name == "printf" && args.first().is_some_and(|a| a.starts_with("-v"));
    }
    let has_acting = matches!(
        name.as_str(),
        "find" | "git" | "rg" | "sort" | "xxd" | "less" | "more"
    );
    let writes_sec_vals: Option<&[&str]> = match name.as_str() {
        "uniq" => Some(&["-f", "-s", "-w"]),
        "xxd" => Some(&["-c", "-l", "-s", "-g", "-o", "-n", "-R"]),
        _ => None,
    };
    if !has_acting && writes_sec_vals.is_none() {
        return false;
    }
    if args.iter().any(|a| built_option_re().is_match(a)) {
        return true;
    }
    if has_acting && args.iter().any(|a| acting_option_matches(&name, a)) {
        return true;
    }
    if let Some(vals) = writes_sec_vals {
        if writes_second(args, vals) {
            return true;
        }
    }
    name == "git" && git_acts(args)
}

fn mentions(stage: &Stage) -> bool {
    let mut refs: Vec<&str> = Vec::with_capacity(1 + stage.bodies.len());
    refs.push(stage.text.as_str());
    let mut seen: HashSet<&str> = HashSet::new();
    for b in &stage.bodies {
        if seen.insert(b.as_str()) {
            refs.push(b.as_str());
        }
    }
    names_pat(ctrl_re(), &refs)
}

fn writes_control(stage: &Stage) -> bool {
    stage
        .writes()
        .into_iter()
        .any(|r| names_pat(ctrl_re(), &[r.raw.as_str(), r.target.as_str()]))
}

fn shows_exceptions(stage: &Stage) -> bool {
    static PY_FLAG: OnceLock<Regex> = OnceLock::new();
    static ALLOW_PROG: OnceLock<Regex> = OnceLock::new();

    if !stage.live.is_empty() || stage.has_writes() || stage.words.is_empty() {
        return false;
    }
    let mut cmd: Vec<&str> = stage.words.iter().map(|s| s.as_str()).collect();
    if shell::bin_name(cmd[0]).starts_with("python") {
        cmd.remove(0);
        let py_re = PY_FLAG.get_or_init(|| Regex::new(r"^(?:-[IBEsSu]+|-m)$").unwrap());
        while !cmd.is_empty() && py_re.is_match(cmd[0]) {
            cmd.remove(0);
        }
    }
    if cmd.len() == 3 && shell::bin_name(cmd[0]) == "run_hook.py" && cmd[1] == "allow" {
        return SHOW_OPTIONS.contains(&cmd[2]);
    }
    if cmd.len() == 3
        && matches!(shell::bin_name(cmd[0]).as_str(), "whoami-guard" | "whoami-guard-hook")
        && cmd[1] == "allow"
    {
        return SHOW_OPTIONS.contains(&cmd[2]);
    }
    let allow_re = ALLOW_PROG.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[/\\])(?:whoami-guard-allow(?:\.\w+)?|egress_guard[./\\]allow(?:\.py)?)$")
            .unwrap()
    });
    cmd.len() == 2 && allow_re.is_match(cmd[0]) && SHOW_OPTIONS.contains(&cmd[1])
}

fn stage_touches(stage: &Stage) -> bool {
    let reads = is_reader(&stage.program());
    let assign = assign_re();
    if assign.is_match(&stage.text)
        || stage.bodies.iter().any(|b| assign.is_match(b))
        || (!reads && stage.words.iter().any(|w| assign.find(w).is_some_and(|m| m.start() == 0)))
    {
        return true;
    }
    if stage.subshell() {
        return writes_control(stage);
    }
    if !mentions(stage) {
        return false;
    }
    if reads {
        writes_control(stage) || acts(stage, ctrl_re())
    } else {
        !shows_exceptions(stage)
    }
}

fn pipes_control_into_code(pipelines: &[Vec<Stage>]) -> bool {
    let defines = pipelines.iter().flat_map(|p| p.iter()).any(|s| s.defines());
    if !defines && !pipelines.iter().flat_map(|p| p.iter()).any(shell::runs_stdin) {
        return false;
    }
    for pipeline in pipelines {
        let mut named = false;
        for stage in pipeline {
            if named && (defines || stage.opens_group() || shell::runs_stdin(stage)) {
                return true;
            }
            named = named || stage.ends_group() || mentions(stage);
        }
    }
    false
}

fn is_board_post(pipeline: &[Stage], k: usize) -> bool {
    static BOARD_FILE: OnceLock<Regex> = OnceLock::new();
    let stage = &pipeline[k];
    let readers = &pipeline[k + 1..];
    if stage.words.first().map(|s| s.as_str()) != Some("thebees")
        || stage.redirects.iter().any(|r| r.operator == "<")
    {
        return false;
    }
    let live_refs: Vec<&str> = stage.live.iter().map(|s| s.as_str()).collect();
    if names_pat(ctrl_re(), &live_refs) {
        return false;
    }
    if stage.has_writes() || readers.iter().any(|r| r.has_writes()) {
        return false;
    }
    if !readers
        .iter()
        .all(|r| shell::PURE_READERS.contains(&r.program().as_str()) && !acts(r, ctrl_re()))
    {
        return false;
    }
    let mut idx = 1;
    while idx < stage.words.len() {
        let w = stage.words[idx].as_str();
        if w == "--json" || w.starts_with("--json=") {
            idx += 1;
        } else if matches!(w, "--room" | "--as") {
            idx += 2;
        } else if w.starts_with("--room=") || w.starts_with("--as=") {
            idx += 1;
        } else if w == "--url" {
            let Some(u) = stage.words.get(idx + 1) else {
                return false;
            };
            if !scan::is_loopback_url_str(u) {
                return false;
            }
            idx += 2;
        } else if let Some(u) = w.strip_prefix("--url=") {
            if !scan::is_loopback_url_str(u) {
                return false;
            }
            idx += 1;
        } else {
            break;
        }
    }
    let rest = stage.words.get(idx..).unwrap_or(&[]);
    let bf_re = BOARD_FILE.get_or_init(|| Regex::new(r"(?s)^(?:--b|[-{$].*--b)").unwrap());
    !rest.is_empty()
        && BOARD_VERBS.contains(&rest[0].as_str())
        && !rest.iter().any(|w| bf_re.is_match(w))
}

fn may_rebind_board(stage: &Stage) -> bool {
    let prog = stage.program();
    if !stage.has_writes()
        && (stage.subshell()
            || ((is_reader(&prog) || prog == "cd") && !acts(stage, rebinds_re())))
    {
        return false;
    }
    stage.defines() || prog == "." || names_pat(rebinds_re(), &[stage.text.as_str()])
}

pub fn shell_touches(cmd: &str) -> bool {
    let maybe_ctrl_or_assign = |s: &str| {
        crate::util::contains_ascii_ci(s, "guard")
            || crate::util::contains_ascii_ci(s, "run_hook")
            || crate::util::contains_ascii_ci(s, "settings")
            || crate::util::contains_ascii_ci(s, "config.toml")
            || crate::util::contains_ascii_ci(s, "hooks.json")
            || crate::util::contains_ascii_ci(s, ".claude")
    };
    let fast_hit = maybe_ctrl_or_assign(cmd)
        || ((cmd.contains('\'') || cmd.contains('"') || cmd.contains('\\'))
            && maybe_ctrl_or_assign(&strip_quoting(cmd)));
    if !fast_hit {
        return false;
    }
    if !names_pat(ctrl_re(), &[cmd]) && !names_pat(assign_re(), &[cmd]) {
        return false;
    }
    let Ok(pipelines) = shell::parse(cmd) else {
        return true;
    };
    let mut posts: Vec<&Stage> = Vec::new();
    let mut others: Vec<&Stage> = Vec::new();
    for pipeline in &pipelines {
        for (k, stage) in pipeline.iter().enumerate() {
            if is_board_post(pipeline, k) {
                posts.push(stage);
            } else {
                others.push(stage);
            }
        }
    }
    if others.iter().any(|s| may_rebind_board(s)) {
        others.extend(posts);
    }
    others.iter().any(|s| stage_touches(s)) || pipes_control_into_code(&pipelines)
}

fn hook_entries(text: &str, is_toml: bool) -> Option<HashSet<(String, String)>> {
    let data: Value = if text.trim().is_empty() {
        json!({})
    } else if is_toml {
        let tv: toml::Value = toml::from_str(text).ok()?;
        serde_json::to_value(tv).ok()?
    } else {
        serde_json::from_str(text).ok()?
    };
    let mut out = HashSet::new();
    let Some(map) = data.as_object() else {
        return Some(out);
    };
    let tables: Vec<(String, &Map<String, Value>)> = match map.get("hooks").and_then(|h| h.as_object()) {
        Some(h) => vec![(String::new(), h)],
        None => map
            .iter()
            .filter_map(|(k, v)| v.as_object().map(|o| (k.clone(), o)))
            .collect(),
    };
    for (ns, tbl) in tables {
        for (event, groups) in tbl {
            let items: Vec<&Value> = match groups.as_array() {
                Some(arr) => arr.iter().collect(),
                None => vec![groups],
            };
            for g in items {
                let spec = py_json_dumps_sorted(g);
                if mark_re().is_match(&spec) {
                    let key = if ns.is_empty() {
                        event.clone()
                    } else {
                        format!("{}:{}", ns, event)
                    };
                    out.insert((key, spec));
                }
            }
        }
    }
    Some(out)
}

fn edited_text(old: &str, inp: &Map<String, Value>) -> String {
    if let Some(c) = inp.get("content") {
        return c.as_str().unwrap_or("").to_string();
    }
    let mut cur = old.to_string();
    let edits: Vec<&Value> = match inp.get("edits").and_then(|v| v.as_array()) {
        Some(arr) => arr.iter().collect(),
        None => vec![],
    };
    if inp.contains_key("edits") {
        for e in edits {
            if let Some(obj) = e.as_object() {
                let a = obj.get("old_string").and_then(|v| v.as_str()).unwrap_or("");
                let b = obj.get("new_string").and_then(|v| v.as_str()).unwrap_or("");
                let all = obj.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
                cur = if all { cur.replace(a, b) } else { cur.replacen(a, b, 1) };
            }
        }
    } else {
        let a = inp.get("old_string").and_then(|v| v.as_str()).unwrap_or("");
        let b = inp.get("new_string").and_then(|v| v.as_str()).unwrap_or("");
        let all = inp.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
        cur = if all { cur.replace(a, b) } else { cur.replacen(a, b, 1) };
    }
    cur
}

fn json_unescape(text: &str) -> String {
    let mut u16s: Vec<u16> = Vec::with_capacity(text.len());
    let mut out = String::with_capacity(text.len());
    let flush_u16 = |buf: &mut Vec<u16>, dst: &mut String| {
        if !buf.is_empty() {
            for r in char::decode_utf16(buf.iter().copied()) {
                if let Ok(ch) = r {
                    dst.push(ch);
                }
            }
            buf.clear();
        }
    };
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 5 < b.len() && b[i + 1] == b'u' {
            if let Ok(hex_str) = std::str::from_utf8(&b[i + 2..i + 6]) {
                if let Ok(code) = u16::from_str_radix(hex_str, 16) {
                    u16s.push(code);
                    i += 6;
                    continue;
                }
            }
        }
        flush_u16(&mut u16s, &mut out);
        if b[i] == b'\\' && i + 1 < b.len() && b[i + 1] == b'/' {
            out.push('/');
            i += 2;
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    flush_u16(&mut u16s, &mut out);
    out.to_lowercase().replace("disableallhooks", "disableAllHooks")
}

fn plugin_states(text: &str) -> Vec<(String, String)> {
    plugin_state_re()
        .captures_iter(text)
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect()
}

fn drops_hook(path: &str, inp: &Map<String, Value>) -> bool {
    let swapped = path.replace('\\', "/").replace('/', "\\");
    if !settings_re().is_match(&swapped) && !settings_re().is_match(path) {
        return false;
    }
    let old = fs::read_to_string(expanduser(path)).unwrap_or_default();
    let new = edited_text(&old, inp);
    let is_toml = path.to_ascii_lowercase().ends_with(".toml");
    let o_un = json_unescape(&old);
    let n_un = json_unescape(&new);
    static DISABLE_ALL: OnceLock<Regex> = OnceLock::new();
    let dis_re = DISABLE_ALL.get_or_init(|| Regex::new(r#""disableAllHooks"\s*:\s*true"#).unwrap());
    if dis_re.is_match(&n_un) && !dis_re.is_match(&o_un) {
        return true;
    }
    if plugin_states(&o_un) != plugin_states(&n_un) {
        return true;
    }
    let before = hook_entries(&old, is_toml);
    let Some(before_set) = before else {
        return false;
    };
    if before_set.is_empty() {
        return false;
    }
    let Some(after_set) = hook_entries(&new, is_toml) else {
        return true;
    };
    !before_set.is_subset(&after_set)
}

fn patch_touches(patch: &str) -> bool {
    static SETTINGS_BASE: OnceLock<Regex> = OnceLock::new();
    static HOOK_OR_MATCHER: OnceLock<Regex> = OnceLock::new();
    let sb = SETTINGS_BASE.get_or_init(|| {
        Regex::new(r"(?:^|[/\\])(?:settings(?:\.local)?\.json|config\.toml|hooks\.json)$").unwrap()
    });
    let hm = HOOK_OR_MATCHER.get_or_init(|| Regex::new(r"(?i)hook|matcher").unwrap());

    let guarded = |p: &str| p.replace('\\', "/").contains(".egress-guard");
    let is_settings = |p: &str| settings_re().is_match(p) || sb.is_match(p);

    let mut cur_op: Option<&str> = None;
    let mut cur_path = String::new();
    let mut cur_lines: Vec<&str> = Vec::new();

    let check_block = |op: &str, path: &str, lines: &[&str]| -> bool {
        let mut moves: Vec<&str> = Vec::new();
        for &ln in lines {
            if let Some(m) = ln.strip_prefix("*** Move to: ") {
                moves.push(m.trim());
            }
        }
        if guarded(path) || moves.iter().any(|m| guarded(m)) {
            return true;
        }
        if moves.iter().any(|m| is_settings(m)) {
            return true;
        }
        if is_settings(path) {
            if op == "Delete" || !moves.is_empty() {
                return true;
            }
            for &ln in lines {
                if (ln.starts_with('+') || ln.starts_with('-'))
                    && (mark_re().is_match(ln) || hm.is_match(ln))
                {
                    return true;
                }
            }
        }
        false
    };

    for ln in patch.lines() {
        let next_hdr = ln
            .strip_prefix("*** Update File: ")
            .map(|p| ("Update", p.trim()))
            .or_else(|| ln.strip_prefix("*** Add File: ").map(|p| ("Add", p.trim())))
            .or_else(|| ln.strip_prefix("*** Delete File: ").map(|p| ("Delete", p.trim())));
        if let Some((op, p)) = next_hdr {
            if let Some(prev_op) = cur_op {
                if check_block(prev_op, &cur_path, &cur_lines) {
                    return true;
                }
            }
            cur_op = Some(op);
            cur_path = p.to_string();
            cur_lines.clear();
        } else if ln.starts_with("*** End Patch") {
            if let Some(prev_op) = cur_op {
                if check_block(prev_op, &cur_path, &cur_lines) {
                    return true;
                }
            }
            cur_op = None;
            cur_lines.clear();
        } else if cur_op.is_some() {
            cur_lines.push(ln);
        }
    }
    if let Some(prev_op) = cur_op {
        if check_block(prev_op, &cur_path, &cur_lines) {
            return true;
        }
    }
    false
}

pub fn touches_controls(event: &Value, home: &Path) -> bool {
    let tool = event.get("tool_name").and_then(|v| v.as_str()).unwrap_or("");
    let inp_val = event.get("tool_input");
    if let Some(s) = inp_val.and_then(|v| v.as_str()) {
        return tool == "apply_patch" && patch_touches(s);
    }
    let Some(inp) = inp_val.and_then(|v| v.as_object()) else {
        return false;
    };
    if SHELL_TOOLS.contains(&tool) {
        return inp
            .iter()
            .filter(|(k, _)| !INERT_KEYS.contains(&k.as_str()))
            .any(|(_, v)| shell_touches(&shell::script(v)));
    }
    if tool == "apply_patch" {
        return inp
            .values()
            .filter_map(|v| v.as_str())
            .any(patch_touches);
    }
    let path = inp
        .get("file_path")
        .or_else(|| inp.get("path"))
        .or_else(|| inp.get("notebook_path"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if path.is_empty() {
        return false;
    }
    if matches!(
        tool,
        "Read" | "Glob" | "Grep" | "LS" | "NotebookRead" | "view_image"
    ) {
        return false;
    }
    let exp = expanduser(path);
    let abs_norm = if exp.is_absolute() {
        exp.clone()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| Path::new(".").to_path_buf())
            .join(&exp)
    };
    let home_res = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let path_res = fs::canonicalize(&abs_norm).unwrap_or_else(|_| normalize_lexical(&abs_norm));
    if path_res == home_res || path_res.starts_with(&home_res) {
        return true;
    }
    let norm_str = normalize_lexical(&abs_norm).to_string_lossy().into_owned();
    let res_str = path_res.to_string_lossy().into_owned();
    if plugin_files_re().is_match(&norm_str) || plugin_files_re().is_match(&res_str) {
        return true;
    }
    drops_hook(&norm_str, inp) || drops_hook(&res_str, inp)
}

fn normalize_lexical(p: &Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut out = std::path::PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

// ---------- Session & approval memory ----------

pub fn env_session_id() -> String {
    for &key in SESSION_ENV_VARS {
        if let Ok(v) = env::var(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

pub fn event_session_id(event: &Value) -> String {
    let Some(obj) = event.as_object() else {
        return String::new();
    };
    for &key in &["session_id", "sessionId", "conversation_id", "conversationId"] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

pub fn epoch_for(home: &Path) -> String {
    let p = home.join("sessions.json");
    let text = match fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return String::new(),
        Err(_) => return EPOCH_BROKEN.to_string(),
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else {
        return EPOCH_BROKEN.to_string();
    };
    match map.get(EPOCH_KEY) {
        None => String::new(),
        Some(Value::String(s)) if s != EPOCH_BROKEN => s.clone(),
        _ => EPOCH_BROKEN.to_string(),
    }
}

struct SessionRec {
    mode: String,
    emails: Vec<String>,
    hosts: Vec<String>,
    until: Option<f64>,
}

fn session_rec_for(home: &Path, sid: &str) -> SessionRec {
    let empty = SessionRec {
        mode: String::new(),
        emails: Vec::new(),
        hosts: Vec::new(),
        until: None,
    };
    if sid.is_empty() {
        return empty;
    }
    let Ok(text) = fs::read_to_string(home.join("sessions.json")) else {
        return empty;
    };
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&text) else {
        return empty;
    };
    let Some(Value::Object(rec)) = root.get(sid) else {
        return empty;
    };
    let until = num_val(rec.get("until"));
    if !until.is_finite() || until <= unix_now() {
        return empty;
    }
    let mode = match rec.get("mode").and_then(|v| v.as_str()) {
        Some("ask") => "ask".to_string(),
        Some("off") => "off".to_string(),
        _ => String::new(),
    };
    SessionRec {
        mode,
        emails: str_vec(rec.get("emails")),
        hosts: str_vec(rec.get("hosts")),
        until: Some(until),
    }
}

fn mac_hex(salt: &str, parts: &[&str]) -> String {
    let key = hex_decode(salt).unwrap_or_default();
    let msg = parts.join("\0");
    let full = hmac_sha256_hex(&key, msg.as_bytes());
    full.chars().take(32).collect()
}

fn load_approvals(home: &Path, create: bool) -> Option<Map<String, Value>> {
    let d: Option<Map<String, Value>> = fs::read_to_string(home.join(APPROVALS))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_object().cloned());
    let valid_salt = d
        .as_ref()
        .and_then(|m| m.get("salt"))
        .and_then(|v| v.as_str())
        .filter(|s| {
            (32..=128).contains(&s.len())
                && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        .map(|s| s.to_string());
    let Some(salt) = valid_salt else {
        if !create {
            return None;
        }
        let mut m = Map::new();
        m.insert("v".to_string(), json!(1));
        m.insert("salt".to_string(), Value::String(random_hex(16)));
        m.insert("pending".to_string(), json!({}));
        m.insert("approved".to_string(), json!({}));
        return Some(m);
    };
    let d = d.unwrap();
    let pending = d
        .get("pending")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let approved = d
        .get("approved")
        .filter(|v| v.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mut m = Map::new();
    m.insert("v".to_string(), json!(1));
    m.insert("salt".to_string(), Value::String(salt));
    m.insert("pending".to_string(), pending);
    m.insert("approved".to_string(), approved);
    Some(m)
}

fn save_approvals(home: &Path, data: &mut Map<String, Value>) {
    let now = unix_now();
    for (name, is_pending, cap) in [("pending", true, MAX_PENDING), ("approved", false, MAX_APPROVED)] {
        if let Some(Value::Object(table)) = data.get_mut(name) {
            let sids: Vec<String> = table.keys().cloned().collect();
            for sid in sids {
                let mut rows: Vec<Value> = match table.get(&sid).and_then(|v| v.as_array()) {
                    Some(arr) => arr
                        .iter()
                        .filter(|e| {
                            if !e.is_object() {
                                return false;
                            }
                            if is_pending {
                                now - num_val(e.get("ts")) < PENDING_TTL
                            } else {
                                num_val(e.get("until")) > now
                            }
                        })
                        .cloned()
                        .collect(),
                    None => Vec::new(),
                };
                if rows.is_empty() {
                    table.remove(&sid);
                } else {
                    if rows.len() > cap {
                        rows = rows.split_off(rows.len() - cap);
                    }
                    table.insert(sid, Value::Array(rows));
                }
            }
        }
    }
    let tmp = home.join(format!("{}.{}.tmp", APPROVALS, std::process::id()));
    if fs::create_dir_all(home).is_ok() {
        let text = serde_json::to_string(&Value::Object(data.clone())).unwrap_or_default();
        if fs::write(&tmp, text).is_ok() {
            if fs::rename(&tmp, home.join(APPROVALS)).is_err() {
                let _ = fs::remove_file(&tmp);
            }
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
}

fn shell_indirect(cmd: &str) -> bool {
    let mut q = '\0';
    for c in cmd.chars() {
        if q == '\'' {
            if c == '\'' {
                q = '\0';
            }
        } else if q == '"' {
            if matches!(c, '$' | '`' | '\\' | '!' | '\n' | '\r') {
                return true;
            }
            if c == '"' {
                q = '\0';
            }
        } else if c == '\'' || c == '"' {
            q = c;
        } else if matches!(
            c,
            '$' | '`' | '<' | '>' | '|' | ';' | '&' | '(' | ')' | '{' | '}' | '[' | ']' | '*'
                | '?' | '~' | '\\' | '%' | '!' | '@' | '#' | '\n' | '\r'
        ) {
            return true;
        }
    }
    q != '\0'
}

fn gh_targets(toks: &[String]) -> Option<BTreeSet<String>> {
    static URL_TOK: OnceLock<Regex> = OnceLock::new();
    static HOST_OK: OnceLock<Regex> = OnceLock::new();
    let url_re = URL_TOK.get_or_init(|| Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*://").unwrap());
    let host_re = HOST_OK.get_or_init(|| Regex::new(r"^[a-z0-9.-]+(?::\d+)?$").unwrap());

    let mut hosts: BTreeSet<String> = BTreeSet::new();
    let mut repo_hosts: BTreeSet<String> = BTreeSet::new();
    let mut i = 2;
    while i < toks.len() {
        let t = &toks[i];
        if url_re.is_match(t) {
            return None;
        }
        let mut val_opt: Option<(&str, String)> = None;
        if matches!(t.as_str(), "--hostname" | "-R" | "--repo") {
            let v = toks.get(i + 1).cloned().unwrap_or_default();
            i += 2;
            val_opt = Some((t.as_str(), v));
        } else if let Some((name, v)) = t.split_once('=').filter(|(n, _)| *n == "--hostname" || *n == "--repo") {
            i += 1;
            val_opt = Some((name, v.to_string()));
        } else if t.starts_with("-R") && t.len() > 2 {
            let v = t[2..].trim_start_matches('=').to_string();
            i += 1;
            val_opt = Some(("-R", v));
        } else if t.starts_with('-') && !t.starts_with("--") && t.len() > 2 && t[2..].contains('R') {
            return None;
        } else {
            i += 1;
        }
        if let Some((name, val_raw)) = val_opt {
            if url_re.is_match(&val_raw) {
                return None;
            }
            let val = val_raw.trim().to_ascii_lowercase();
            let val = val.trim_end_matches('.');
            if name == "--hostname" {
                hosts.insert(val.to_string());
            } else if val.matches('/').count() >= 2 {
                if let Some((h, _)) = val.split_once('/') {
                    repo_hosts.insert(h.trim_end_matches('.').to_string());
                }
            }
        }
    }
    hosts.extend(repo_hosts);
    if hosts.is_empty() {
        if let Ok(h) = env::var("GH_HOST") {
            let h = h.trim().to_ascii_lowercase();
            if !h.is_empty() {
                hosts.insert(h);
            }
        }
        if let Ok(r) = env::var("GH_REPO") {
            let r = r.trim().to_ascii_lowercase();
            if r.matches('/').count() >= 2 {
                if let Some((h, _)) = r.split_once('/') {
                    hosts.insert(h.to_string());
                }
            }
        }
        if hosts.is_empty() {
            hosts.insert("github.com".to_string());
        }
    }
    if hosts.iter().all(|h| !h.is_empty() && host_re.is_match(h)) {
        Some(hosts)
    } else {
        None
    }
}

fn gh_destination(cmd: &str, cwd: &str) -> Option<Vec<String>> {
    if shell_indirect(cmd) {
        return None;
    }
    let toks = shell::words(cmd).ok()?;
    if toks.len() < 2
        || !matches!(toks[0].to_ascii_lowercase().as_str(), "gh" | "gh.exe")
        || !GH_REMEMBER.contains(&toks[1].as_str())
    {
        return None;
    }
    let hosts = gh_targets(&toks)?;
    let mut set: BTreeSet<String> = BTreeSet::new();
    set.insert("cmd:gh".to_string());
    set.insert(format!("sub:{}", toks[1]));
    set.insert(format!("cwd:{}", cwd));
    for h in hosts {
        set.insert(format!("host:{}", h));
    }
    Some(set.into_iter().collect())
}

fn destinations(event: &Value) -> Option<Vec<String>> {
    let tool = event.get("tool_name").and_then(|v| v.as_str()).unwrap_or("");
    let inp = event.get("tool_input").cloned().unwrap_or_else(|| json!({}));
    if !SHELL_TOOLS.contains(&tool) {
        return Some(vec![format!(
            "call:{}\0{}",
            tool,
            py_json_dumps_sorted(&inp)
        )]);
    }
    let cmd = inp.as_object()?.get("command")?.as_str()?;
    let cwd = event.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
    gh_destination(cmd, cwd)
}

fn approval_key(salt: &str, finding: &Finding, dests: &[String]) -> String {
    let mut parts: Vec<&str> = Vec::with_capacity(3 + dests.len());
    parts.push("approval");
    parts.push(&finding.kind);
    parts.push(&finding.needle);
    for d in dests {
        parts.push(d);
    }
    mac_hex(salt, &parts)
}

fn call_mac(salt: &str, event: &Value) -> String {
    let tool = event.get("tool_name").and_then(|v| v.as_str()).unwrap_or("");
    let inp = event.get("tool_input").cloned().unwrap_or_else(|| json!({}));
    let dumped = py_json_dumps_sorted(&inp);
    mac_hex(salt, &["call", tool, &dumped])
}

fn approved_keys(
    data: Option<&Map<String, Value>>,
    sid: &str,
    ask_mode: bool,
    epoch: &str,
) -> HashSet<String> {
    let mut out = HashSet::new();
    if sid.is_empty() || epoch == EPOCH_BROKEN {
        return out;
    }
    let Some(d) = data else {
        return out;
    };
    let Some(rows) = d
        .get("approved")
        .and_then(|v| v.get(sid))
        .and_then(|v| v.as_array())
    else {
        return out;
    };
    let now = unix_now();
    for e in rows {
        let Some(obj) = e.as_object() else { continue };
        let Some(k) = obj.get("k").and_then(|v| v.as_str()) else {
            continue;
        };
        let until = num_val(obj.get("until"));
        let e_epoch = obj.get("e").and_then(|v| v.as_str()).unwrap_or("");
        let m_flag = obj.get("m").and_then(|v| v.as_bool()).unwrap_or(false);
        if until > now && e_epoch == epoch && (ask_mode || !m_flag) {
            out.insert(k.to_string());
        }
    }
    out
}

pub fn is_codex(event: &Value, codex_flag: bool) -> bool {
    let env_codex = env::var("EGRESS_GUARD_AGENT")
        .map(|v| v.trim().eq_ignore_ascii_case("codex"))
        .unwrap_or(false);
    let has_turn = event.as_object().is_some_and(|o| o.contains_key("turn_id"));
    let tool = event.get("tool_name").and_then(|v| v.as_str()).unwrap_or("");
    codex_flag || env_codex || has_turn || matches!(tool, "exec_command" | "apply_patch" | "shell")
}

fn ask_pending(
    home: &Path,
    event: &Value,
    sid: &str,
    data_opt: Option<Map<String, Value>>,
    keys: &[(String, bool)],
    epoch: &str,
) {
    if sid.is_empty() || keys.is_empty() || epoch == EPOCH_BROKEN {
        return;
    }
    let Some(mut data) = data_opt.or_else(|| load_approvals(home, true)) else {
        return;
    };
    let salt = data
        .get("salt")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let tuid = event
        .get("tool_use_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let cm = call_mac(&salt, event);
    let keys_val: Vec<Value> = keys.iter().map(|(k, m)| json!([k, m])).collect();
    let entry = json!({
        "id": tuid,
        "call": cm,
        "ts": unix_now(),
        "e": epoch,
        "keys": keys_val,
    });
    if let Some(Value::Object(pending)) = data.get_mut("pending") {
        let mut rows = pending
            .get(sid)
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        rows.push(entry);
        pending.insert(sid.to_string(), Value::Array(rows));
    }
    save_approvals(home, &mut data);
}

pub fn remember(event: &Value, home: &Path, codex_flag: bool) -> Value {
    let sid = event_session_id(event);
    let perm_mode = event
        .get("permission_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if sid.is_empty()
        || is_codex(event, codex_flag)
        || matches!(perm_mode, "bypassPermissions" | "dontAsk")
    {
        return json!({});
    }
    let Some(mut data) = load_approvals(home, false) else {
        return json!({});
    };
    let salt = data
        .get("salt")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let now = unix_now();
    let tuid = event
        .get("tool_use_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let cm = call_mac(&salt, event);

    let hit_opt = {
        let Some(rows) = data
            .get_mut("pending")
            .and_then(|p| p.as_object_mut())
            .and_then(|p| p.get_mut(&sid))
            .and_then(|v| v.as_array_mut())
        else {
            return json!({});
        };
        let pos = rows.iter().position(|e| {
            e.is_object()
                && e.get("id").and_then(|v| v.as_str()).unwrap_or("") == tuid
                && e.get("call").and_then(|v| v.as_str()).unwrap_or("") == cm
                && now - num_val(e.get("ts")) < PENDING_TTL
        });
        pos.map(|idx| rows.remove(idx))
    };
    let Some(hit) = hit_opt else {
        return json!({});
    };
    let epoch = hit.get("e").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if epoch != epoch_for(home) || epoch == EPOCH_BROKEN {
        save_approvals(home, &mut data);
        return json!({});
    }
    let rec = session_rec_for(home, &sid);
    let env_mode = env::var("EGRESS_GUARD_MODE")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let cur_mode = if !rec.mode.is_empty() {
        rec.mode.as_str()
    } else {
        env_mode.as_str()
    };
    let ask_now = cur_mode == "ask";
    let until = rec.until.unwrap_or(now + APPROVAL_HOURS * 3600.0);
    let mut n = 0usize;
    if let Some(keys) = hit.get("keys").and_then(|v| v.as_array()) {
        let approved_table = data
            .entry("approved")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .unwrap();
        let mut rows_ok = approved_table
            .get(&sid)
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for item in keys {
            let Some(arr) = item.as_array() else { continue };
            if arr.len() != 2 {
                continue;
            }
            let Some(k) = arr[0].as_str() else { continue };
            let ask_mode = arr[1].as_bool().unwrap_or(false);
            if ask_mode && !ask_now {
                continue;
            }
            rows_ok.push(json!({"k": k, "m": ask_mode, "until": until, "e": epoch}));
            n += 1;
        }
        approved_table.insert(sid.clone(), Value::Array(rows_ok));
    }
    save_approvals(home, &mut data);
    if n > 0 {
        let folder = Path::new(event.get("cwd").and_then(|v| v.as_str()).unwrap_or(""))
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        log_record_to(
            home,
            &json!({
                "ts": now,
                "event": "PostToolUse",
                "tool": event.get("tool_name"),
                "remembered": n,
                "session": sid,
                "folder": folder,
            }),
        );
    }
    json!({})
}

// ---------- Escalation helpers ----------

fn extract_hosts(event: &Value, allowed: &[String]) -> Vec<String> {
    static HOST_RE: OnceLock<Regex> = OnceLock::new();
    let re = HOST_RE.get_or_init(|| {
        Regex::new(r"(?i)https?://(?:[^/\s'@\x22]*@)?([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)").unwrap()
    });
    let text = event
        .get("tool_input")
        .map(|v| serde_json::to_string(v).unwrap_or_default())
        .unwrap_or_default();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for cap in re.captures_iter(&text) {
        let h = cap
            .get(1)
            .unwrap()
            .as_str()
            .to_ascii_lowercase();
        let h = h.trim_end_matches('.').to_string();
        if seen.insert(h.clone())
            && !allowed
                .iter()
                .any(|a| h == *a || h.ends_with(&format!(".{}", a)))
        {
            out.push(h);
            if out.len() >= MAX_HOSTS {
                break;
            }
        }
    }
    out
}

fn allow_cmd(args: &[String]) -> String {
    let exe = env::current_exe().unwrap_or_else(|_| Path::new("whoami-guard-allow").to_path_buf());
    let sibling = exe.parent().map(|p| p.join("whoami-guard-allow"));
    let mut argv: Vec<String> = if let Some(sib) = sibling.filter(|p| p.exists()) {
        vec![sib.to_string_lossy().into_owned()]
    } else {
        vec![exe.to_string_lossy().into_owned(), "allow".to_string()]
    };
    argv.extend(args.iter().cloned());
    format!("`! {}`", shlex_join(&argv))
}

fn owner_handoff(event: &Value, codex_flag: bool) -> &'static str {
    if !is_codex(event, codex_flag) {
        return " Please paste the exception command above for the user to run with !.";
    }
    " CODEX — NEXT RESPONSE, BEFORE ANY MORE TOOLS: briefly name the blocked operation in the user's language, then paste the exact ! command above in a code block and tell the user to paste and run it. Do not replace the command with a yes/no question, a form, a board entry, or an apology. Do not run it yourself. WAIT FOR EXECUTION, NOT VERBAL APPROVAL: a <user_shell_command> result with Exit code: 0 is the user's execution confirmation. Acknowledge it immediately and retry the unchanged blocked operation once; do not wait for 'done'/'gotowe' or ask the user to repeat it. For an installation command, verify the installation instead of reinstalling. If the command fails, report its actual error and do not assume approval. Do not rewrite a denied operation to bypass the hook."
}

fn control_escalation(event: &Value, codex_flag: bool) -> String {
    let sid = event_session_id(event);
    if sid.is_empty() {
        return "This call has no session id, so a scoped exception cannot be issued. Report the missing session id to the user; do not choose another session.".to_string();
    }
    let cmd = allow_cmd(&[
        "--control-once".to_string(),
        control::digest(event),
        "--session".to_string(),
        sid,
    ]);
    format!(
        "Owner-run exception: {}. This grants one unchanged tool call in this session for 10 minutes; it does not turn off other checks. For commands that read scripts or files, show those contents for review too: the exception binds the command, not file contents.{}",
        cmd,
        owner_handoff(event, codex_flag)
    )
}

fn host_helps(
    ident: &Identity,
    event: &Value,
    hosts: &[String],
    strict: bool,
    codex: bool,
) -> bool {
    if hosts.is_empty() {
        return false;
    }
    let inp = event.get("tool_input").cloned().unwrap_or_else(|| json!({}));
    if serde_json::to_string(&inp).map(|s| s.len()).unwrap_or(0) > FUZZY_MAX {
        return false;
    }
    let mut expanded = ident.clone();
    expanded.allow_hosts.extend(hosts.iter().cloned());
    let tool = event.get("tool_name").and_then(|v| v.as_str()).unwrap_or("");
    let cwd = event.get("cwd").and_then(|v| v.as_str());
    let after = scan::scan_tool_call(tool, &inp, &expanded, strict, cwd, true);
    after.is_empty() || (!codex && after.iter().all(|f| f.kind.contains('@')))
}

fn escalation(
    ident: &Identity,
    event: &Value,
    kinds: &[String],
    strict: bool,
    found: &[Finding],
    codex_flag: bool,
) -> String {
    let mut out = String::new();
    if !ident.allow_emails.is_empty() {
        let joined = ident
            .allow_emails
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            " Addresses the user approved for agents (use one of them instead): {}.",
            joined
        ));
    }
    let codex = is_codex(event, codex_flag);
    let hosts = extract_hosts(event, &ident.allow_hosts);
    let (mut args, what): (Vec<String>, &str) = if !kinds.is_empty()
        && kinds
            .iter()
            .all(|k| k.split('@').next().unwrap_or("") == "contact-email")
        && !codex
    {
        let addrs: BTreeSet<String> = found
            .iter()
            .filter(|f| {
                f.kind.split('@').next().unwrap_or("") == "contact-email"
                    && !f.needle.is_empty()
                    && !f.needle.starts_with('-')
            })
            .map(|f| f.needle.clone())
            .collect();
        let a: Vec<String> = if addrs.is_empty() {
            vec!["--email".to_string(), "ADDRESS".to_string()]
        } else {
            addrs
                .into_iter()
                .take(3)
                .flat_map(|e| ["--email".to_string(), e])
                .collect()
        };
        (a, "allows that address")
    } else if host_helps(ident, event, &hosts, strict, codex) {
        let a: Vec<String> = hosts
            .into_iter()
            .flat_map(|h| ["--host".to_string(), h])
            .collect();
        (a, "allows these sites")
    } else if codex {
        out.push_str(" No scoped host exception would allow this call in Codex. Stop and explain what data would be sent and why. Leave the decision and any manual action to the user.");
        return out;
    } else {
        (
            vec!["1".to_string(), "--ask".to_string()],
            "turns blocks into questions for one hour",
        )
    };

    let sid = event_session_id(event);
    let where_str = if !sid.is_empty() {
        args.push("--session".to_string());
        args.push(sid);
        "in this session only"
    } else {
        args.push("--session".to_string());
        args.push("ID".to_string());
        "in one session (this call carried no session id: the command refuses without --session; `--list` and its error message show the ids)"
    };
    out.push_str(&format!(
        " If sending this is really needed for the user's task, stop and ask the user: say what you want to send, to which site and why, and give them this command, which {} {}: {}. Do not retry with the data rewritten or encoded.{}",
        what,
        where_str,
        allow_cmd(&args),
        owner_handoff(event, codex_flag)
    ));
    out
}

// ---------- AI author check ----------

const AI_WORD: &str = r"(?:claude|anthropic|codex|openai|chatgpt|gpt-?\d[\w.-]*|copilot|gemini|cursor(?:\s+agent)?|devin|aider|windsurf|codeium|amazon\s+q|tabnine)";
const AI_REACH: usize = 120;

fn is_git_verb(word: &str) -> bool {
    const VERBS: &[&str] = &[
        "commit-tree",
        "cherry-pick",
        "commit",
        "merge",
        "tag",
        "am",
        "rebase",
        "revert",
        "notes",
    ];
    for &v in VERBS {
        if word.len() >= v.len()
            && word.is_char_boundary(v.len())
            && word[..v.len()].eq_ignore_ascii_case(v)
        {
            let next_word = word[v.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !next_word {
                return true;
            }
        }
    }
    false
}

fn commits(words: &[String]) -> bool {
    let mut after_git = false;
    let mut value = false;
    for word in words {
        if value {
            value = false;
        } else if after_git && word.starts_with('-') {
            value = word.eq_ignore_ascii_case("-c") || GIT_VALUES.contains(&word.as_str());
        } else if after_git && is_git_verb(word) {
            return true;
        } else {
            let low = word.to_ascii_lowercase();
            after_git = (low.ends_with("git") || low.ends_with("git.exe"))
                && shell::bin_name(word) == "git";
        }
    }
    false
}

fn ai_field(words: &[String]) -> String {
    static AUTHOR_FIELD: OnceLock<Regex> = OnceLock::new();
    static AI_NAME: OnceLock<Regex> = OnceLock::new();
    static AI_ADDR: OnceLock<Regex> = OnceLock::new();

    let af = AUTHOR_FIELD.get_or_init(|| {
        Regex::new(r"(?is)^(?:--auth\w*|user\.name|user\.(?P<email>email)|GIT_(?:AUTHOR|COMMITTER)_(?:NAME|(?P<mail>EMAIL)))(?:=(?P<value>.*))?$").unwrap()
    });
    let ai_name = AI_NAME.get_or_init(|| {
        Regex::new(&format!(r"(?i)\b{}\b|@(?:anthropic|openai)\.com", AI_WORD)).unwrap()
    });
    let ai_addr = AI_ADDR.get_or_init(|| {
        Regex::new(&format!(r"(?i)^{}\b|@(?:anthropic|openai)\.com", AI_WORD)).unwrap()
    });

    for (i, word) in words.iter().enumerate() {
        let following = words.get(i + 1).map(|s| s.as_str()).unwrap_or("");
        let Some(cap) = af.captures(word) else {
            continue;
        };
        let has_eq = cap.name("value").is_some();
        let val = cap.name("value").map(|m| m.as_str()).unwrap_or(following);
        let is_email = cap.name("email").is_some() || cap.name("mail").is_some();
        let matched = if is_email {
            ai_addr.is_match(val)
        } else {
            ai_name.is_match(val)
        };
        if matched {
            let s = if has_eq {
                word.clone()
            } else {
                format!("{} {}", word, following)
            };
            return s.trim().chars().take(80).collect();
        }
    }
    String::new()
}

fn message_files(stage: &Stage, start: &str, folder_in: &str) -> HashSet<String> {
    static MSG_FILE: OnceLock<Regex> = OnceLock::new();
    let mf = MSG_FILE.get_or_init(|| Regex::new(r"(?s)^(?:--fi\w*(?:=|$)|-[a-zA-Z]*?F)(.*)$").unwrap());

    let mut names: Vec<String> = stage
        .redirects
        .iter()
        .filter(|r| r.operator == "<")
        .map(|r| r.target.clone())
        .collect();
    let mut last = String::new();
    let mut folder = folder_in.to_string();
    let mut folders: HashSet<String> = HashSet::new();
    folders.insert(start.to_string());
    folders.insert(folder.clone());

    for (i, word) in stage.words.iter().enumerate() {
        let following = stage.words.get(i + 1).map(|s| s.as_str()).unwrap_or("");
        if word == "-C" {
            folder = path_join_str(&folder, following);
        } else if word.starts_with('-') {
            if let Some(cap) = mf.captures(word) {
                let g = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                last = if !g.is_empty() {
                    g.to_string()
                } else {
                    following.to_string()
                };
            }
        }
    }
    folders.insert(folder);
    if !last.is_empty() {
        names.push(last);
    }
    let mut out = HashSet::new();
    for name in names {
        if name.is_empty() {
            continue;
        }
        let exp = expanduser_str(&name);
        for f in &folders {
            out.insert(path_join_str(f, &exp));
        }
    }
    out
}

fn read_message(name: &str) -> String {
    let p = Path::new(name);
    let Ok(meta) = fs::metadata(p) else {
        return String::new();
    };
    if !meta.is_file() {
        return String::new();
    }
    let half = MAX_MSG_FILE / 2;
    let Ok(mut f) = fs::File::open(p) else {
        return String::new();
    };
    let mut start = vec![0u8; half];
    let n1 = f.read(&mut start).unwrap_or(0);
    start.truncate(n1);
    let size = meta.len() as usize;
    if size > half {
        use std::io::{Seek, SeekFrom};
        let seek_pos = half.max(size.saturating_sub(half)) as u64;
        if f.seek(SeekFrom::Start(seek_pos)).is_ok() {
            let mut end = vec![0u8; half];
            let n2 = f.read(&mut end).unwrap_or(0);
            start.extend_from_slice(&end[..n2]);
        }
    }
    String::from_utf8_lossy(&start).into_owned()
}

pub fn ai_claim(text: &str) -> String {
    static AI_EVENT: OnceLock<Regex> = OnceLock::new();
    let re = AI_EVENT.get_or_init(|| {
        Regex::new(&format!(
            r#"(?i)(?P<trailer>co-?authored-?by\s*:\s*)|(?P<author>--author[=\s]+["']?)|(?P<field>(?:user\.(?:email|name)|GIT_(?:AUTHOR|COMMITTER)_(?:EMAIL|NAME))\s*=\s*["']?)|(?P<vendor>@(?:anthropic|openai)\.com|\b{}\b)|(?P<stop>\s+|["'<>])"#,
            AI_WORD
        ))
        .unwrap()
    });
    let mut opened: HashMap<&'static str, (usize, usize)> = HashMap::new();
    let mut in_address = false;
    for cap in re.captures_iter(text) {
        let m = cap.get(0).unwrap();
        let found = m.as_str();
        if cap.name("vendor").is_some() {
            let address = found.starts_with('@');
            for (&field, &(st_start, st_end)) in &opened {
                let near = m.start().saturating_sub(st_end) <= AI_REACH;
                let ok = match field {
                    "trailer" => {
                        if in_address {
                            address && text[m.end()..].starts_with('>')
                        } else {
                            near
                        }
                    }
                    "author" => near || address,
                    "field" => address || m.start() == st_end,
                    _ => false,
                };
                if ok {
                    return text[st_start..m.end()]
                        .split_whitespace()
                        .collect::<Vec<_>>()
                        .join(" ")
                        .chars()
                        .take(80)
                        .collect();
                }
            }
        } else if cap.name("trailer").is_some() {
            opened.insert("trailer", (m.start(), m.end()));
            in_address = false;
        } else if cap.name("author").is_some() {
            opened.insert("author", (m.start(), m.end()));
        } else if cap.name("field").is_some() {
            opened.insert("field", (m.start(), m.end()));
        } else {
            // stop
            opened.remove("field");
            if found == "\"" || found == "'" || found.contains('\n') {
                opened.clear();
            } else if found == ">" && in_address {
                opened.remove("trailer");
            }
            in_address = found == "<" || (in_address && found != ">");
        }
    }
    String::new()
}

fn split_raw_words(cmd: &str) -> Vec<String> {
    cmd.split(|c: char| {
        c.is_whitespace() || matches!(c, '\'' | '"' | '`' | ';' | '&' | '|' | '(' | ')' | '$')
    })
    .filter(|s| !s.is_empty())
    .map(|s| s.to_string())
    .collect()
}

pub fn ai_author(event: &Value) -> String {
    let tool = event.get("tool_name").and_then(|v| v.as_str()).unwrap_or("");
    if !SHELL_TOOLS.contains(&tool) {
        return String::new();
    }
    let Some(inp) = event.get("tool_input").and_then(|v| v.as_object()) else {
        return String::new();
    };
    let cmd_val = inp.get("command").or_else(|| inp.get("cmd"));
    let cmd = match cmd_val {
        Some(v) => shell::script(v),
        None => String::new(),
    };
    if cmd.is_empty() || !crate::util::contains_ascii_ci(&cmd, "git") {
        return String::new();
    }
    let raw_words = split_raw_words(&cmd);

    let stages: Vec<Stage> = match shell::parse(&cmd) {
        Ok(pipes) => pipes.into_iter().flatten().collect(),
        Err(_) => vec![Stage {
            words: raw_words.clone(),
            ..Default::default()
        }],
    };
    let steps: Vec<&Stage> = stages
        .iter()
        .filter(|st| st.program() == "cd" || commits(&st.words))
        .collect();
    if steps.iter().all(|st| st.program() == "cd") && !commits(&raw_words) {
        return String::new();
    }
    let claim = ai_claim(&cmd);
    if !claim.is_empty() {
        return claim;
    }
    for st in &stages {
        let f = ai_field(&st.words);
        if !f.is_empty() {
            return f;
        }
    }
    let start = event
        .get("cwd")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(".")
        .to_string();
    let mut folder = start.clone();
    let mut files: BTreeSet<String> = BTreeSet::new();
    for st in steps {
        if st.program() == "cd" {
            let target = st.command()[1..]
                .iter()
                .find(|w| !w.starts_with('-'))
                .map(|s| s.as_str())
                .unwrap_or("~");
            folder = path_join_str(&folder, &expanduser_str(target));
        } else {
            for f in message_files(st, &start, &folder) {
                files.insert(f);
            }
        }
        if files.len() > MAX_MSG_FILES {
            return "maybe: more message files than the guard reads".to_string();
        }
    }
    for name in files {
        let claim = ai_claim(&read_message(&name));
        if !claim.is_empty() {
            let base = Path::new(&name)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or(name);
            return format!("{} (in {})", claim, base);
        }
    }
    String::new()
}

// ---------- Decision & entrypoints ----------

fn hard_kinds(ident: &Identity, kinds: &[String]) -> Vec<String> {
    let mut out: Vec<String> = kinds
        .iter()
        .filter(|k| {
            !k.contains('@')
                && (!ASK_KINDS.contains(&k.as_str())
                    || (k.as_str() == "contact-email" && ident.contact_fields == "deny")
                    || (k.as_str() != "contact-email" && ident.fuzzy == "deny"))
        })
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn decide(
    event: &Value,
    ident: &Identity,
    strict: bool,
    home: &Path,
    codex_flag: bool,
) -> Value {
    let t0 = Instant::now();
    let sid = event_session_id(event);
    let folder = Path::new(event.get("cwd").and_then(|v| v.as_str()).unwrap_or(""))
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tool = event.get("tool_name").and_then(|v| v.as_str()).unwrap_or("");

    if touches_controls(event, home) && !control::consume(event, home) {
        log_record_to(
            home,
            &json!({
                "ts": unix_now(),
                "tool": tool,
                "blocked": true,
                "kinds": ["self-protection"],
                "session": sid,
                "folder": folder,
            }),
        );
        return json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": format!("{}{}", SELF_REASON, control_escalation(event, codex_flag)),
            }
        });
    }

    let allow_ai = env::var("EGRESS_GUARD_AI_AUTHOR")
        .map(|v| v.trim().eq_ignore_ascii_case("allow"))
        .unwrap_or(false);
    if !allow_ai {
        let what = ai_author(event);
        if !what.is_empty() {
            log_record_to(
                home,
                &json!({
                    "ts": unix_now(),
                    "tool": tool,
                    "blocked": true,
                    "kinds": ["ai-author"],
                    "session": sid,
                    "folder": folder,
                }),
            );
            return json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": AI_AUTHOR_REASON.replace("{what}", &what),
                }
            });
        }
    }

    let rec = session_rec_for(home, &sid);
    let mut eff_ident = ident.clone();
    if !rec.emails.is_empty() || !rec.hosts.is_empty() {
        eff_ident.allow_emails.extend(rec.emails);
        eff_ident.allow_hosts.extend(rec.hosts);
    }

    let inp = event.get("tool_input").cloned().unwrap_or_else(|| json!({}));
    let cwd = event.get("cwd").and_then(|v| v.as_str());
    let mut found = scan::scan_tool_call(tool, &inp, &eff_ident, strict, cwd, true);

    let env_mode = env::var("EGRESS_GUARD_MODE")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let mode = if !rec.mode.is_empty() {
        rec.mode
    } else {
        env_mode
    };
    let codex = is_codex(event, codex_flag);
    let mut approved_count = 0usize;
    let mut memo: Vec<(String, bool)> = Vec::new();
    let mut app_data: Option<Map<String, Value>> = None;
    let mut epoch = String::new();

    if !found.is_empty() && !sid.is_empty() && mode != "off" && !codex {
        epoch = epoch_for(home);
        let found_kinds: Vec<String> = found
            .iter()
            .map(|f| f.kind.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let hset: HashSet<String> = hard_kinds(&eff_ident, &found_kinds).into_iter().collect();
        let ask_mode = mode == "ask";
        if let Some(dests) = destinations(event) {
            if ask_mode || found.iter().any(|f| !hset.contains(&f.kind)) {
                let d = load_approvals(home, false).or_else(|| load_approvals(home, true));
                if let Some(dmap) = d {
                    let salt = dmap
                        .get("salt")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let ok = approved_keys(Some(&dmap), &sid, ask_mode, &epoch);
                    let mut keep = Vec::new();
                    for f in found {
                        let exact = hset.contains(&f.kind);
                        if exact && !ask_mode {
                            keep.push(f);
                            continue;
                        }
                        let k = approval_key(&salt, &f, &dests);
                        if ok.contains(&k) {
                            approved_count += 1;
                            continue;
                        }
                        keep.push(f);
                        memo.push((k, exact));
                    }
                    found = keep;
                    app_data = Some(dmap);
                }
            }
        }
    }

    let kinds: Vec<String> = found
        .iter()
        .map(|f| f.kind.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ms = (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
    let mut log_obj = json!({
        "ts": unix_now(),
        "tool": tool,
        "blocked": !found.is_empty(),
        "kinds": kinds,
        "session": sid,
        "folder": folder,
        "ms": ms,
    });
    if approved_count > 0 {
        log_obj
            .as_object_mut()
            .unwrap()
            .insert("approved".to_string(), json!(approved_count));
    }
    log_record_to(home, &log_obj);

    if found.is_empty() || mode == "off" {
        return json!({});
    }
    let mut hard = if mode == "ask" {
        Vec::new()
    } else {
        hard_kinds(&eff_ident, &kinds)
    };
    if codex && hard.is_empty() {
        hard = kinds.clone();
    }
    if !hard.is_empty() {
        let reason = format!(
            "{}{}",
            REASON.replace("{kinds}", &kinds.join(", ")),
            escalation(&eff_ident, event, &kinds, strict, &found, codex_flag)
        );
        return json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        });
    }

    ask_pending(home, event, &sid, app_data, &memo, &epoch);
    let memory = if !memo.is_empty() {
        " If the user approves, the same data in the same call (for gh: the same gh command group, target host and folder) is not asked about again in this session (until the session exception ends, otherwise 2 hours; `whoami-guard-allow --clear` forgets)."
    } else {
        ""
    };
    let reason = format!(
        "{}{}{}",
        ASK_REASON.replace("{kinds}", &kinds.join(", ")),
        escalation(&eff_ident, event, &kinds, strict, &found, codex_flag),
        memory
    );
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": reason,
        }
    })
}

pub fn handle(
    event: &Value,
    ident: Option<&Identity>,
    strict: bool,
    home: &Path,
    codex_flag: bool,
) -> Result<Value, String> {
    if event.get("hook_event_name").and_then(|v| v.as_str()) == Some("PostToolUse") {
        return Ok(remember(event, home, codex_flag));
    }
    if let Some(id) = ident {
        Ok(decide(event, id, strict, home, codex_flag))
    } else {
        let (id, st) = load_identity_from(home)?;
        Ok(decide(event, &id, st, home, codex_flag))
    }
}

pub fn log_record(rec: &Value) {
    log_record_to(&egress_home(), rec);
}

pub fn log_record_to(home: &Path, rec: &Value) {
    if fs::create_dir_all(home).is_err() {
        return;
    }
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(home.join("log.jsonl"))
    {
        let _ = writeln!(f, "{}", rec);
    }
}

pub fn serve(addr: &str, codex_flag: bool) -> i32 {
    let home = egress_home();
    let (ident, strict) = match load_identity_from(&home) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("whoami-guard: failed to load identity: {}", e);
            return 1;
        }
    };
    let listener = match TcpListener::bind(addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("whoami-guard: bind {}: {}", addr, e);
            return 1;
        }
    };
    let ident = Arc::new(ident);
    let home = Arc::new(home);
    for stream in listener.incoming().flatten() {
        let ident = Arc::clone(&ident);
        let home = Arc::clone(&home);
        thread::spawn(move || {
            let mut reader = BufReader::new(&stream);
            let mut content_len = 0usize;
            let mut first_line = String::new();
            if reader.read_line(&mut first_line).is_err() {
                return;
            }
            loop {
                let mut hdr = String::new();
                match reader.read_line(&mut hdr) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = hdr.trim();
                        if trimmed.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = trimmed.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
            }
            let mut body = vec![0u8; content_len.min(16 * 1024 * 1024)];
            let _ = reader.read_exact(&mut body);
            let event: Value = if body.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(&body).unwrap_or_else(|_| json!({}))
            };
            let is_post = event.get("hook_event_name").and_then(|v| v.as_str()) == Some("PostToolUse");
            let out = if is_post {
                json!({})
            } else {
                decide(&event, &ident, strict, &home, codex_flag)
            };
            let payload = out.to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            );
            let mut w = &stream;
            let _ = w.write_all(resp.as_bytes());
        });
    }
    0
}

pub fn run(args: &[String]) -> i32 {
    let codex_flag = args.iter().any(|a| a == "--codex");
    if args.len() >= 2 && args[0] == "--serve" {
        return serve(&args[1], codex_flag);
    }
    let home = egress_home();
    let mut raw = String::new();
    let read_res = std::io::stdin().read_to_string(&mut raw);
    let parsed_event: Result<Value, String> = read_res
        .map_err(|e| e.to_string())
        .and_then(|_| {
            if raw.trim().is_empty() {
                Ok(json!({}))
            } else {
                serde_json::from_str::<Value>(&raw).map_err(|e| e.to_string())
            }
        });

    let mut is_post = false;
    let out_res: Result<Value, String> = parsed_event.and_then(|mut event| {
        if let Some(obj) = event.as_object_mut() {
            if event_session_id(&Value::Object(obj.clone())).is_empty() {
                let env_sid = env_session_id();
                if !env_sid.is_empty() {
                    obj.insert("session_id".to_string(), Value::String(env_sid));
                }
            }
            if obj.get("hook_event_name").and_then(|v| v.as_str()) == Some("PostToolUse") {
                is_post = true;
                return Ok(remember(&event, &home, codex_flag));
            }
        }
        handle(&event, None, false, &home, codex_flag)
    });

    match out_res {
        Ok(out) => {
            if !out.as_object().is_some_and(|m| m.is_empty()) {
                print!("{}", out);
            }
            0
        }
        Err(err) => {
            if is_post {
                log_record_to(
                    &home,
                    &json!({
                        "ts": unix_now(),
                        "event": "PostToolUse",
                        "kinds": ["guard-error"],
                        "error": err,
                    }),
                );
                return 0;
            }
            log_record_to(
                &home,
                &json!({
                    "ts": unix_now(),
                    "blocked": true,
                    "kinds": ["guard-error"],
                    "error": err,
                }),
            );
            let deny = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": "whoami-guard failed (Error) and blocked this call to be safe. Tell the user; do not retry the same call.",
                }
            });
            print!("{}", deny);
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_and_unicode_escape_self_protection() {
        assert!(shell_touches("rm -rf ~/.claude/plugins/whoami-guard"));
        assert!(shell_touches("mv ~/.claude ~/.claude.bak"));
        assert!(shell_touches("claude plugin disable whoami-guard"));
        assert!(shell_touches("claude plugin marketplace remove whoami-guard"));
        // Reading plugins stays allowed
        assert!(!shell_touches("ls ~/.claude/plugins"));

        let fake_home = Path::new("/tmp/egress-test-home");
        assert!(touches_controls(
            &json!({
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "/tmp/user/.claude/plugins/installed_plugins.json",
                    "content": "{}"
                }
            }),
            fake_home
        ));

        let mut inp = Map::new();
        inp.insert(
            "content".to_string(),
            Value::String(r#"{"\u0064isableAllHooks": true}"#.to_string()),
        );
        assert!(drops_hook("/tmp/nonexistent/.claude/settings.json", &inp));

        let mut inp2 = Map::new();
        inp2.insert(
            "content".to_string(),
            Value::String(r#"{"enabledPlugins": {"whoami-guard@official": false}}"#.to_string()),
        );
        assert!(drops_hook("/tmp/nonexistent/.claude/settings.local.json", &inp2));
    }
}
