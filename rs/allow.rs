use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::control;
use crate::hook::{self, APPROVALS, EPOCH_BROKEN, EPOCH_KEY};
use crate::util::{egress_home, expanduser, home_dir, random_hex, unix_now};

pub const USAGE: &str = "usage: whoami-guard-allow [HOURS] [--email ADDR]... [--host HOST]... [--ask|--off] [--session ID|--latest] [--list|--clear] | --control-once DIGEST --session ID";
pub const LOCK: &str = "sessions.lock";
pub const LOCK_WAIT_SECS: f64 = 3.0;
const LOG_TAIL_BYTES: u64 = 2_000_000;
const LOG_TAIL_LINES: usize = 5000;
const AGY_APP_DIRS: &[&str] = &["antigravity-cli", "antigravity", "antigravity-ide"];

fn until_val(v: &Value) -> f64 {
    let Some(obj) = v.as_object() else {
        return 0.0;
    };
    hook::num_val(obj.get("until"))
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    match v.and_then(|x| x.as_array()) {
        Some(arr) => arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        None => Vec::new(),
    }
}

fn load_sessions(home: &Path) -> Map<String, Value> {
    let Ok(text) = fs::read_to_string(home.join("sessions.json")) else {
        return Map::new();
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else {
        return Map::new();
    };
    let now = unix_now();
    map.into_iter().filter(|(_, v)| until_val(v) > now).collect()
}

fn remembered_counts(home: &Path) -> HashMap<String, usize> {
    let Ok(text) = fs::read_to_string(home.join(APPROVALS)) else {
        return HashMap::new();
    };
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&text) else {
        return HashMap::new();
    };
    let Some(Value::Object(approved)) = root.get("approved") else {
        return HashMap::new();
    };
    let now = unix_now();
    let epoch = hook::epoch_for(home);
    let mut out = HashMap::new();
    for (sid, rows) in approved {
        let Some(arr) = rows.as_array() else {
            continue;
        };
        let n = arr
            .iter()
            .filter(|e| {
                e.is_object()
                    && until_val(e) > now
                    && e.get("e").and_then(|v| v.as_str()).unwrap_or("") == epoch
            })
            .count();
        if n > 0 {
            out.insert(sid.clone(), n);
        }
    }
    out
}

fn log_lines(home: &Path) -> Vec<String> {
    let path = home.join("log.jsonl");
    let Ok(meta) = fs::metadata(&path) else {
        return Vec::new();
    };
    let size = meta.len();
    let Ok(mut f) = fs::File::open(&path) else {
        return Vec::new();
    };
    let mut buf = Vec::new();
    if size > LOG_TAIL_BYTES {
        if f.seek(SeekFrom::Start(size - LOG_TAIL_BYTES)).is_err() {
            return Vec::new();
        }
        if f.read_to_end(&mut buf).is_err() {
            return Vec::new();
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            buf.drain(..=pos);
        }
    } else if f.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let all: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    if all.len() > LOG_TAIL_LINES {
        all[all.len() - LOG_TAIL_LINES..].to_vec()
    } else {
        all
    }
}

fn sessions_from_log(lines: &[String]) -> Vec<(String, String, f64)> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<(String, String, f64)> = Vec::new();
    for line in lines.iter().rev() {
        let Ok(Value::Object(rec)) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let sid = rec
            .get("session")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !sid.is_empty() && seen.insert(sid.clone()) {
            let folder = rec
                .get("folder")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let ts = hook::num_val(rec.get("ts"));
            out.push((sid, folder, ts));
        }
    }
    out
}

fn blocked_without_session(lines: &[String], since: f64) -> bool {
    for line in lines.iter().rev() {
        let Ok(Value::Object(rec)) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let ts = hook::num_val(rec.get("ts"));
        if ts < since {
            return false;
        }
        let blocked = rec.get("blocked").and_then(|v| v.as_bool()).unwrap_or(false);
        let sid = rec.get("session").and_then(|v| v.as_str()).unwrap_or("");
        if blocked && sid.is_empty() {
            return true;
        }
    }
    false
}

fn agy_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |p: PathBuf| {
        if !seen.contains(&p) && p.is_dir() {
            seen.insert(p.clone());
            roots.push(p);
        }
    };
    if let Ok(app_dir) = env::var("ANTIGRAVITY_APP_DATA_DIR") {
        let trimmed = app_dir.trim();
        if !trimmed.is_empty() {
            add(expanduser(trimmed));
        }
    }
    let h = home_dir();
    for name in AGY_APP_DIRS {
        add(h.join(".gemini").join(name));
    }
    if let Ok(rd) = fs::read_dir(&h) {
        for entry in rd.flatten() {
            let fname = entry.file_name();
            let name_str = fname.to_string_lossy();
            if name_str.starts_with(".agy-") {
                if let Ok(ft) = entry.file_type() {
                    if ft.is_dir() && !ft.is_symlink() {
                        for sub in AGY_APP_DIRS {
                            add(entry.path().join(".gemini").join(sub));
                        }
                    }
                }
            }
        }
    }
    roots
}

fn agy_sessions() -> Vec<(String, String, f64)> {
    let mut seen: HashMap<String, f64> = HashMap::new();
    for root in agy_roots() {
        for (dir, dirs_only) in [(root.join("brain"), true), (root.join("conversations"), false)] {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let fname = entry.file_name();
                let name = fname.to_string_lossy();
                if name.starts_with('.') {
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let sid = if dirs_only {
                    if !ft.is_dir() {
                        continue;
                    }
                    name.to_string()
                } else {
                    if !ft.is_file() || !name.ends_with(".db") {
                        continue;
                    }
                    name[..name.len() - 3].to_string()
                };
                if sid.is_empty() {
                    continue;
                }
                let mtime = fs::symlink_metadata(entry.path())
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);
                seen.entry(sid)
                    .and_modify(|v| {
                        if mtime > *v {
                            *v = mtime;
                        }
                    })
                    .or_insert(mtime);
            }
        }
    }
    let mut items: Vec<(String, String, f64)> = seen
        .into_iter()
        .map(|(sid, m)| (sid, String::new(), m))
        .collect();
    items.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
    items
}

fn match_prefix(
    candidates: &[(String, String, f64)],
    prefix: &str,
) -> Vec<(String, String, f64)> {
    if let Some(exact) = candidates.iter().find(|s| s.0 == prefix) {
        return vec![exact.clone()];
    }
    let mut seen = HashSet::new();
    let mut hits = Vec::new();
    for s in candidates {
        if s.0.starts_with(prefix) && seen.insert(s.0.clone()) {
            hits.push(s.clone());
        }
    }
    hits
}

fn cwd_name() -> String {
    env::current_dir()
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

fn pick_session(home: &Path, prefix: &str, latest: bool) -> Result<(String, String), String> {
    let lines = log_lines(home);
    let sessions = sessions_from_log(&lines);
    let folder_of: HashMap<String, String> = sessions
        .iter()
        .filter(|s| !s.1.is_empty())
        .map(|s| (s.0.clone(), s.1.clone()))
        .collect();
    let env_sid = hook::env_session_id();

    if !prefix.is_empty() {
        let mut candidates = sessions.clone();
        for k in load_sessions(home).keys() {
            candidates.push((k.clone(), folder_of.get(k).cloned().unwrap_or_default(), 0.0));
        }
        if !env_sid.is_empty() {
            let f = folder_of.get(&env_sid).cloned().unwrap_or_else(cwd_name);
            candidates.push((env_sid.clone(), f, unix_now()));
        }
        if let Some(exact) = candidates.iter().find(|s| s.0 == prefix) {
            let f = if !exact.1.is_empty() {
                exact.1.clone()
            } else {
                folder_of.get(&exact.0).cloned().unwrap_or_default()
            };
            return Ok((exact.0.clone(), f));
        }
        candidates.extend(agy_sessions());
        let hits = match_prefix(&candidates, prefix);
        if hits.len() != 1 {
            if hits.is_empty() {
                let near = if sessions.is_empty() {
                    "none in the hook log".to_string()
                } else {
                    sessions
                        .iter()
                        .take(6)
                        .map(|s| {
                            format!(
                                "{} (folder {})",
                                s.0,
                                if s.1.is_empty() { "?" } else { &s.1 }
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                };
                return Err(format!(
                    "--session {}: no matching session; recent sessions: {}",
                    prefix, near
                ));
            }
            let listing = hits
                .iter()
                .take(6)
                .map(|s| s.0.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "--session {}: more than one matching session ({})",
                prefix, listing
            ));
        }
        let h = &hits[0];
        let f = if !h.1.is_empty() {
            h.1.clone()
        } else {
            folder_of.get(&h.0).cloned().unwrap_or_default()
        };
        return Ok((h.0.clone(), f));
    }

    if latest {
        if let Some(first) = sessions.first() {
            return Ok((first.0.clone(), first.1.clone()));
        }
        if !env_sid.is_empty() {
            return Ok((env_sid, cwd_name()));
        }
        let agy = agy_sessions();
        if let Some(first) = agy.first() {
            return Ok((first.0.clone(), String::new()));
        }
        return Err("no session found in the hook log or Antigravity session store".to_string());
    }

    if !env_sid.is_empty() {
        let f = folder_of.get(&env_sid).cloned().unwrap_or_else(cwd_name);
        return Ok((env_sid, f));
    }
    if sessions.is_empty() {
        return Err("no session found in the hook log (pass --session ID or --latest)".to_string());
    }
    let newest_ts = sessions[0].2;
    let recent: Vec<&(String, String, f64)> =
        sessions.iter().filter(|s| s.2 >= newest_ts - 600.0).collect();
    let listing = recent
        .iter()
        .take(6)
        .map(|s| {
            format!(
                "--session {} (folder {})",
                s.0,
                if s.1.is_empty() { "?" } else { &s.1 }
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    if blocked_without_session(&lines, unix_now() - 600.0) {
        return Err(format!(
            "a call blocked in the last 10 minutes carried no session id, so the newest session may be the wrong one; pass --latest or add the session you mean: {}",
            listing
        ));
    }
    if recent.len() > 1 {
        return Err(format!(
            "several agent sessions were active in the last 10 minutes; use the command from the block message, pass --latest, or add one of: {}",
            listing
        ));
    }
    Ok((sessions[0].0.clone(), sessions[0].1.clone()))
}

struct ParsedArgs {
    emails: Vec<String>,
    hosts: Vec<String>,
    session: String,
    flags: HashSet<String>,
    hours: f64,
}

fn is_duration_str(a: &str) -> bool {
    if a.is_empty() {
        return false;
    }
    let mut dots = 0usize;
    let mut digits = 0usize;
    for b in a.bytes() {
        if b == b'.' {
            dots += 1;
            if dots > 1 {
                return false;
            }
        } else if b.is_ascii_digit() {
            digits += 1;
        } else {
            return false;
        }
    }
    digits > 0
}

fn parse_args(args: &[String]) -> Result<ParsedArgs, String> {
    let mut parsed = ParsedArgs {
        emails: Vec::new(),
        hosts: Vec::new(),
        session: String::new(),
        flags: HashSet::new(),
        hours: 2.0,
    };
    let mut nums: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let mut matched_val = false;
        for &flag in &["--email", "--host", "--session"] {
            if a == flag || a.starts_with(&format!("{}=", flag)) {
                matched_val = true;
                let val = if a == flag {
                    let v = args.get(i + 1).map(|s| s.trim()).unwrap_or("").to_string();
                    i += 2;
                    v
                } else {
                    let v = a.split_once('=').unwrap().1.trim().to_string();
                    i += 1;
                    v
                };
                if val.is_empty() || val.starts_with('-') {
                    return Err(format!("{} requires a non-flag value", flag));
                }
                match flag {
                    "--session" => parsed.session = val,
                    "--email" => parsed.emails.push(val),
                    _ => parsed.hosts.push(val),
                }
                break;
            }
        }
        if matched_val {
            continue;
        }
        if matches!(
            a.as_str(),
            "--clear" | "--list" | "--ask" | "--off" | "--latest" | "-h" | "--help"
        ) {
            parsed.flags.insert(a.clone());
        } else if is_duration_str(a) {
            nums.push(a.clone());
        } else {
            return Err(format!("unrecognized argument '{}'", a));
        }
        i += 1;
    }
    if nums.len() > 1 {
        return Err(format!("unexpected extra duration '{}'", nums[1]));
    }
    if let Some(first) = nums.first() {
        parsed.hours = first.parse::<f64>().unwrap_or(2.0);
    }
    Ok(parsed)
}

pub fn acquire_lock(home: &Path) -> Option<PathBuf> {
    let lock = home.join(LOCK);
    let deadline = Instant::now() + Duration::from_secs_f64(LOCK_WAIT_SECS);
    loop {
        if fs::create_dir_all(home).is_err() {
            return None;
        }
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&lock) {
            Ok(_) => return Some(lock),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return None,
        }
        if Instant::now() > deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn write_sessions(home: &Path, data: &Map<String, Value>) -> Result<(), std::io::Error> {
    fs::create_dir_all(home)?;
    let tmp = home.join(format!("sessions.json.{}.tmp", std::process::id()));
    let text = serde_json::to_string_pretty(&Value::Object(data.clone()))
        .unwrap_or_else(|_| "{}".to_string());
    fs::write(&tmp, text)?;
    if let Err(e) = fs::rename(&tmp, home.join("sessions.json")) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn format_hours(h: f64) -> String {
    if (h - h.round()).abs() < 1e-9 {
        format!("{}", h as i64)
    } else {
        format!("{}", h)
    }
}

fn format_py_list(items: &[String]) -> String {
    let inner = items
        .iter()
        .map(|s| format!("'{}'", s.replace('\'', "\\'")))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{}]", inner)
}

fn do_change(home: &Path, now: f64, parsed: &ParsedArgs) -> i32 {
    if parsed.flags.contains("--clear") {
        let mut m = Map::new();
        m.insert(EPOCH_KEY.to_string(), Value::String(random_hex(8)));
        if let Err(e) = write_sessions(home, &m) {
            eprintln!(
                "whoami-guard: could not write sessions.json ({}); exceptions and remembered approvals are STILL ACTIVE",
                e
            );
            return 1;
        }
        println!("whoami-guard: all session exceptions ended, remembered approvals revoked");
        if let Err(e) = fs::remove_file(home.join(APPROVALS)) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "whoami-guard: the approvals file could not be deleted ({}); its approvals are revoked anyway and count for nothing",
                    e
                );
            }
        }
        return 0;
    }

    let mut data = load_sessions(home);
    let latest = parsed.flags.contains("--latest");
    if !parsed.session.is_empty() && latest {
        eprintln!("whoami-guard: cannot combine --session and --latest; nothing changed");
        return 1;
    }
    let (sid, folder) = match pick_session(home, &parsed.session, latest) {
        Ok(x) => x,
        Err(err) => {
            eprintln!("whoami-guard: {}; nothing changed", err);
            return 1;
        }
    };
    let mode = if parsed.flags.contains("--off") {
        "off"
    } else if parsed.flags.contains("--ask") || (parsed.emails.is_empty() && parsed.hosts.is_empty()) {
        "ask"
    } else {
        ""
    };

    let mut rec = data
        .get(&sid)
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let old_folder = rec
        .get("folder")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let new_folder = if !folder.is_empty() { folder } else { old_folder };
    rec.insert("until".to_string(), json!(now + parsed.hours * 3600.0));
    rec.insert("folder".to_string(), Value::String(new_folder.clone()));
    if !mode.is_empty() {
        rec.insert("mode".to_string(), Value::String(mode.to_string()));
    }
    let mut emails_set: BTreeSet<String> = str_list(rec.get("emails")).into_iter().collect();
    for e in &parsed.emails {
        emails_set.insert(e.clone());
    }
    let emails_vec: Vec<String> = emails_set.into_iter().collect();

    let mut hosts_set: BTreeSet<String> = str_list(rec.get("hosts")).into_iter().collect();
    for h in &parsed.hosts {
        hosts_set.insert(h.clone());
    }
    let hosts_vec: Vec<String> = hosts_set.into_iter().collect();

    rec.insert("emails".to_string(), json!(emails_vec));
    rec.insert("hosts".to_string(), json!(hosts_vec));
    let out_mode = rec
        .get("mode")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("normal")
        .to_string();
    data.insert(sid.clone(), Value::Object(rec));

    let mut epoch = hook::epoch_for(home);
    if epoch == EPOCH_BROKEN {
        epoch = random_hex(8);
    }
    data.insert(EPOCH_KEY.to_string(), Value::String(epoch));
    if let Err(e) = write_sessions(home, &data) {
        eprintln!(
            "whoami-guard: could not write sessions.json ({}); nothing changed",
            e
        );
        return 1;
    }
    let short_sid: String = sid.chars().take(8).collect();
    println!(
        "whoami-guard: session {}... (folder {}) for {} h: mode={}, emails={}, hosts={}",
        short_sid,
        if new_folder.is_empty() { "?" } else { &new_folder },
        format_hours(parsed.hours),
        out_mode,
        format_py_list(&emails_vec),
        format_py_list(&hosts_vec),
    );
    0
}

fn do_control_once(home: &Path, args: &[String]) -> i32 {
    if args.len() != 4 || args[0] != "--control-once" || args[2] != "--session" {
        eprintln!("Use exactly --control-once DIGEST --session ID from the block message.");
        return 1;
    }
    let key = &args[1];
    let prefix = &args[3];
    if prefix.is_empty() {
        return 1;
    }
    let (sid, _) = match pick_session(home, prefix, false) {
        Ok(x) => x,
        Err(err) => {
            eprintln!("{}", err);
            return 1;
        }
    };
    let epoch = hook::epoch_for(home);
    if epoch == EPOCH_BROKEN {
        eprintln!("sessions.json is unreadable; no control approval granted.");
        return 1;
    }
    if let Err(e) = control::grant(home, &sid, key, &epoch) {
        eprintln!("Control approval failed: {}", e);
        return 1;
    }
    println!(
        "One exact control operation approved for session {}; expires in 10 minutes. Other checks remain active. Codex: this successful user command confirms execution; retry the unchanged operation now, without asking for 'done' or another confirmation.",
        sid
    );
    0
}

pub fn run(args: &[String]) -> i32 {
    let home = egress_home();
    let is_control = args
        .iter()
        .any(|a| a == "--control-once" || a.starts_with("--control-once="));
    let parsed = if !is_control {
        match parse_args(args) {
            Ok(p) => {
                if p.flags.contains("-h") || p.flags.contains("--help") {
                    println!("{}", USAGE);
                    return 0;
                }
                Some(p)
            }
            Err(err) => {
                eprintln!("whoami-guard: {}; nothing changed", err);
                return 1;
            }
        }
    } else {
        None
    };

    let now = unix_now();
    let needs_lock = is_control
        || parsed
            .as_ref()
            .is_some_and(|p| p.flags.contains("--clear") || !p.flags.contains("--list"));
    if needs_lock {
        let Some(lock) = acquire_lock(&home) else {
            eprintln!(
                "whoami-guard: sessions.json is locked by another whoami-guard-allow (or the folder is not writable); nothing changed. If no other one is running, delete {} and retry.",
                home.join(LOCK).display()
            );
            return 1;
        };
        let code = if is_control {
            do_control_once(&home, args)
        } else {
            do_change(&home, now, parsed.as_ref().unwrap())
        };
        let _ = fs::remove_file(lock);
        return code;
    }

    let data = load_sessions(&home);
    let mut rem = remembered_counts(&home);
    for (sid, v) in &data {
        let short_sid: String = sid.chars().take(8).collect();
        let folder = v.get("folder").and_then(|x| x.as_str()).unwrap_or("");
        let mode = v
            .get("mode")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("normal");
        let emails = str_list(v.get("emails"));
        let hosts = str_list(v.get("hosts"));
        let left = ((until_val(v) - now) / 3600.0 * 10.0).round() / 10.0;
        let rc = rem.remove(sid).unwrap_or(0);
        println!(
            "{}...  folder={}  mode={}  emails={}  hosts={}  {:.1} h left  remembered approvals={}",
            short_sid,
            folder,
            mode,
            format_py_list(&emails),
            format_py_list(&hosts),
            left,
            rc
        );
    }
    if data.is_empty() {
        println!("whoami-guard: no session exceptions");
    }
    for (sid, n) in rem {
        let short_sid: String = sid.chars().take(8).collect();
        println!("{}...  remembered approvals={} (no exception)", short_sid, n);
    }
    let lines = log_lines(&home);
    for (sid, folder, ts) in sessions_from_log(&lines).into_iter().take(6) {
        let short_sid: String = sid.chars().take(12).collect();
        let mins = ((now - ts) / 60.0).round() as i64;
        println!(
            "session {}  folder={}  last call {} min ago",
            short_sid,
            if folder.is_empty() { "?" } else { &folder },
            mins
        );
    }
    0
}
