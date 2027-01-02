use regex::Regex;
use serde::Serialize;
use std::sync::OnceLock;

use crate::util::shlex_join;

pub const MAX_DEPTH: usize = 32;
pub const MAX_STEPS: usize = 10_000;
pub const MAX_WRAPPED: usize = 200;

pub const KEYWORDS: &[&str] = &["if", "while", "until", "then", "do", "else", "elif", "time", "!", "{"];
pub const GROUP_STARTS: &[&str] = &["{", "if", "while", "until", "for", "select", "case"];
pub const GROUP_ENDS: &[&str] = &["}", "done", "fi", "esac"];
pub const DISCARDS: &[&str] = &["/dev/null", "1", "2"];
pub const PURE_READERS: &[&str] = &[
    "cat", "grep", "egrep", "fgrep", "rg", "ls", "head", "tail", "wc", "echo", "cut", "tr", "diff",
    "stat", "file", "du", "df", "realpath", "readlink", "dirname", "basename", "pwd", "md5",
    "md5sum", "shasum", "sha256sum", "cksum", "cmp", "nl", "od", "test", "[",
];

const DECLARE: &[&str] = &["function", "declare", "typeset", "local", "readonly", "export"];
const WRAPPERS: &[&str] = &[
    "sudo", "doas", "env", "exec", "command", "builtin", "nohup", "time", "nice", "ionice",
    "timeout", "stdbuf", "setsid", "caffeinate", "arch", "busybox", "noglob", "nocorrect",
    "coproc",
];
const RUN_THEIR_INPUT: &[&str] = &[
    "eval", "source", ".", "su", "parallel", "at", "batch", "crontab", "iex", "invoke-expression",
];
const STDIN_PATHS: &[&str] = &["/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"];
const STDIN_SET: &[&str] = &["-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unparsed(pub String);

impl std::fmt::Display for Unparsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Unparsed: {}", self.0)
    }
}

impl std::error::Error for Unparsed {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Redirect {
    pub operator: String,
    pub target: String,
    pub raw: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Stage {
    pub text: String,
    pub comment: String,
    pub words: Vec<String>,
    pub redirects: Vec<Redirect>,
    pub bodies: Vec<String>,
    pub live: Vec<String>,
}

impl Stage {
    pub fn command(&self) -> &[String] {
        let mut start = 0;
        while start < self.words.len() {
            let w = &self.words[start];
            if KEYWORDS.contains(&w.as_str()) || is_assignment(w) {
                start += 1;
            } else {
                break;
            }
        }
        &self.words[start..]
    }

    pub fn program(&self) -> String {
        self.command().first().map(|s| bin_name(s)).unwrap_or_default()
    }

    pub fn subshell(&self) -> bool {
        let cmd = self.command();
        cmd.len() == 1 && cmd[0].starts_with('(')
    }

    pub fn opens_group(&self) -> bool {
        if self.subshell() {
            return true;
        }
        let kw_len = self.words.len() - self.command().len();
        let end = (kw_len + 1).min(self.words.len());
        self.words[..end].iter().any(|w| GROUP_STARTS.contains(&w.as_str()))
    }

    pub fn ends_group(&self) -> bool {
        self.words.first().is_some_and(|w| GROUP_ENDS.contains(&w.as_str()))
    }

    pub fn defines(&self) -> bool {
        let prog = self.program();
        let cmd = self.command();
        prog.ends_with("()")
            || cmd.get(1).is_some_and(|s| s == "()")
            || prog == "function"
            || prog == "alias"
    }

    pub fn writes(&self) -> Vec<&Redirect> {
        self.redirects
            .iter()
            .filter(|r| r.operator.contains('>') && !DISCARDS.contains(&r.target.as_str()))
            .collect()
    }

    pub fn has_writes(&self) -> bool {
        self.redirects
            .iter()
            .any(|r| r.operator.contains('>') && !DISCARDS.contains(&r.target.as_str()))
    }
}

pub fn is_assignment(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return false;
    }
    let mut i = 1;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
        i += 1;
    }
    if i < b.len() && b[i] == b'[' {
        i += 1;
        while i < b.len() && b[i] != b']' {
            i += 1;
        }
        if i >= b.len() {
            return false;
        }
        i += 1;
    }
    if i < b.len() && b[i] == b'+' {
        i += 1;
    }
    i < b.len() && b[i] == b'='
}

pub fn bin_name(word: &str) -> String {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word).to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

pub fn script(value: &serde_json::Value) -> String {
    if let Some(s) = value.as_str() {
        return s.to_string();
    }
    let arr = match value.as_array() {
        Some(a) => a,
        None => return String::new(),
    };
    let argv: Vec<String> = arr
        .iter()
        .map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => "None".to_string(),
            serde_json::Value::Bool(b) => if *b { "True" } else { "False" }.to_string(),
            other => other.to_string(),
        })
        .collect();
    let wrapped = argv.len() == 3
        && matches!(bin_name(&argv[0]).as_str(), "bash" | "sh" | "zsh")
        && matches!(argv[1].as_str(), "-c" | "-lc");
    if wrapped {
        argv[2].clone()
    } else if argv.len() == 1 {
        argv[0].clone()
    } else {
        shlex_join(&argv)
    }
}

pub fn parse(line: &str) -> Result<Vec<Vec<Stage>>, Unparsed> {
    let mut pipelines: Vec<Vec<Stage>> = Vec::new();
    let mut steps = 0usize;
    let mut parser = Parser::new(line, &mut pipelines, 0, &mut steps);
    parser.commands("", false)?;
    Ok(pipelines)
}

pub fn words(text: &str) -> Result<Vec<String>, Unparsed> {
    let pipelines = parse(text)?;
    if pipelines.len() != 1 || pipelines[0].len() != 1 {
        return Err(Unparsed("not one command".to_string()));
    }
    Ok(pipelines.into_iter().next().unwrap().into_iter().next().unwrap().words)
}

pub fn runs_stdin(stage: &Stage) -> bool {
    reads_code(stage.command())
        || (!stage.live.is_empty() && !PURE_READERS.contains(&stage.program().as_str()))
}

fn awk_runs_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"system\s*\(|\|\s*(?:getline|"|&)"#).unwrap())
}

fn shell_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:ba|z|da|k|fi|a|c|tc|mk)?sh$").unwrap())
}

fn sudo_shell_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^(?:-\w*[si]|--shell|--login)").unwrap())
}

fn xargs_flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)^-[0prtxoeil]*(?:(?P<value>[ILnPsEdaJRS])(?P<given>.+)?|[eil].*)?$").unwrap())
}

fn xargs_long_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)^--(?:null|no-run-if-empty|verbose|interactive|exit|open-tty|show-limits|eof|replace|[\w-]+=.*)$")
            .unwrap()
    })
}

fn lang_spec(base: &str) -> Option<(&'static str, &'static str)> {
    match base {
        "python" => Some(("bBdEhiIOPqsSuvVx", "[cm]")),
        "perl" => Some(("aclnpsStTuUwWX0", "[eE]")),
        "ruby" => Some(("alnpsSvwW", "e")),
        "node" => Some(("i", "[ep]")),
        "php" => Some(("nqHC", "[rfBREF]")),
        "osascript" => Some(("i", "e")),
        "lua" => Some(("iEv", "e")),
        "expect" => Some(("di", "c")),
        "tclsh" => Some(("-", "")),
        "pwsh" | "powershell" => Some(("-", "(?i:c(?:om\\w*)?|f(?:i\\w*)?|e(?:c|nc\\w*)?)\\b")),
        _ => None,
    }
}

fn reads_code(command: &[String]) -> bool {
    if command.is_empty() {
        return false;
    }
    let name = bin_name(&command[0]);
    let args = &command[1..];
    if command[0].contains('$') || command[0].contains('`') || RUN_THEIR_INPUT.contains(&name.as_str()) {
        return true;
    }
    if WRAPPERS.contains(&name.as_str()) {
        return wrapped_reads_code(&name, args);
    }
    if name == "xargs" {
        return xargs_runs_input(args);
    }
    if shell_name_re().is_match(&name) {
        return shell_reads_code(args);
    }
    let stripped = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if let Some((plain, code)) = lang_spec(stripped) {
        return interpreter_reads_code(plain, code, args);
    }
    if name.ends_with("awk") {
        return args.iter().any(|a| awk_runs_re().is_match(a));
    }
    if PURE_READERS.contains(&name.as_str()) {
        return false;
    }
    args.join(" ").contains("-f -") || args.iter().any(|a| STDIN_PATHS.iter().any(|p| a.ends_with(p)))
}

fn wrapped_reads_code(name: &str, args: &[String]) -> bool {
    if args.len() > MAX_WRAPPED
        || (name == "sudo" && args.iter().any(|a| sudo_shell_re().is_match(a)))
    {
        return true;
    }
    for k in 0..args.len() {
        if !WRAPPERS.contains(&bin_name(&args[k]).as_str()) && reads_code(&args[k..]) {
            return true;
        }
    }
    false
}

fn may_be_stdin(s: &str) -> bool {
    STDIN_SET.contains(&s) || s.bytes().any(|b| matches!(b, b'$' | b'`' | b'{'))
}

fn xargs_runs_input(args: &[String]) -> bool {
    let mut k = 0;
    let mut values: Vec<String> = Vec::new();
    while k < args.len() && args[k].starts_with('-') && args[k] != "--" {
        if let Some(cap) = xargs_flag_re().captures(&args[k]) {
            let apart = cap.name("value").is_some() && cap.name("given").is_none();
            if apart {
                if let Some(v) = args.get(k + 1) {
                    values.push(v.clone());
                }
                k += 2;
            } else {
                if let Some((_, eq_v)) = args[k].split_once('=') {
                    values.push(eq_v.to_string());
                }
                if let Some((_, i_v)) = args[k].split_once('i') {
                    values.push(i_v.to_string());
                }
                if let Some(g) = cap.name("given") {
                    values.push(g.as_str().to_string());
                }
                k += 1;
            }
        } else if xargs_long_re().is_match(&args[k]) {
            if let Some((_, eq_v)) = args[k].split_once('=') {
                values.push(eq_v.to_string());
            }
            if let Some((_, i_v)) = args[k].split_once('i') {
                values.push(i_v.to_string());
            }
            k += 1;
        } else {
            return true;
        }
    }
    let target = if args.get(k).is_some_and(|s| s == "--") {
        &args[(k + 1).min(args.len())..]
    } else {
        &args[k.min(args.len())..]
    };
    if target.is_empty() {
        return false;
    }
    let replaced = values.iter().any(|v| !v.is_empty() && target[0].contains(v.as_str()));
    replaced
        || !PURE_READERS.contains(&bin_name(&target[0]).as_str())
        || target.iter().any(|a| a.starts_with("--pre"))
}

fn shell_reads_code(args: &[String]) -> bool {
    let mut inline = false;
    let mut value = false;
    for (k, arg) in args.iter().enumerate() {
        if value {
            value = false;
        } else if arg == "--" {
            let next = args.get(k + 1);
            return match next {
                None => true,
                Some(a) => {
                    if inline {
                        script_reads_code(a)
                    } else {
                        may_be_stdin(a)
                    }
                }
            };
        } else if arg.starts_with("--") {
            value = matches!(arg.as_str(), "--rcfile" | "--init-file" | "--emulate");
            inline = inline || arg.starts_with("--command");
        } else if (arg.starts_with('-') || arg.starts_with('+')) && arg.len() > 1 {
            inline = inline || (arg.starts_with('-') && arg.contains('c'));
            if arg.contains('s') && !inline {
                return true;
            }
            value = arg.contains('o') || arg.contains('O');
        } else {
            return if inline {
                script_reads_code(arg)
            } else {
                may_be_stdin(arg)
            };
        }
    }
    true
}

fn script_reads_code(text: &str) -> bool {
    match parse(text) {
        Ok(pipelines) => pipelines.iter().flat_map(|p| p.iter()).any(runs_stdin),
        Err(_) => true,
    }
}

fn interpreter_reads_code(plain_chars: &str, code_pat: &str, args: &[String]) -> bool {
    let plain_re = Regex::new(&format!("^-[{}]+$", plain_chars)).unwrap();
    let code_re = if code_pat.is_empty() {
        Regex::new(r"(?s)^--(?:eval|print)\b.*$").unwrap()
    } else {
        Regex::new(&format!(r"(?s)^(?:-[{}]*(?:{}).*|--(?:eval|print)\b.*)$", plain_chars, code_pat)).unwrap()
    };
    let mut unsure = false;
    for (k, arg) in args.iter().enumerate() {
        if may_be_stdin(arg) {
            return true;
        }
        if code_re.is_match(arg) {
            return args.get(k + 1).is_some_and(|s| s == "-");
        }
        if !arg.starts_with('-') {
            return unsure;
        }
        unsure = !plain_re.is_match(arg);
    }
    true
}

fn open_brackets(text: &str, mut depth: usize) -> usize {
    for b in text.bytes() {
        if b == b'[' {
            depth += 1;
        } else if b == b']' {
            depth = depth.saturating_sub(1);
        }
    }
    depth
}

fn unquote(raw: &str) -> String {
    if raw.starts_with("$'") && raw.ends_with('\'') && raw.len() >= 3 {
        return decode_ansi_c(&raw[2..raw.len() - 1]);
    }
    if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        return raw[1..raw.len() - 1].to_string();
    }
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        return unescape_double(&raw[1..raw.len() - 1]);
    }
    if let Some(rest) = raw.strip_prefix('\\') {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

fn unescape_double(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(&nxt) = chars.peek() {
                if matches!(nxt, '\\' | '"' | '$' | '`') {
                    out.push(nxt);
                    chars.next();
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

fn decode_ansi_c(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' || i + 1 >= b.len() {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        i += 1;
        match b[i] {
            b'x' => {
                i += 1;
                let start = i;
                while i < b.len() && i - start < 2 && b[i].is_ascii_hexdigit() {
                    i += 1;
                }
                if i > start {
                    if let Ok(v) = u32::from_str_radix(&s[start..i], 16) {
                        if let Some(c) = char::from_u32(v) {
                            out.push(c);
                        }
                    }
                } else {
                    out.push_str("\\x");
                }
            }
            b'u' | b'U' => {
                let max_d = if b[i] == b'u' { 4 } else { 8 };
                let flag = b[i] as char;
                i += 1;
                let start = i;
                while i < b.len() && i - start < max_d && b[i].is_ascii_hexdigit() {
                    i += 1;
                }
                if i > start {
                    if let Ok(v) = u32::from_str_radix(&s[start..i], 16) {
                        if v <= 0x10FFFF {
                            if let Some(c) = char::from_u32(v) {
                                out.push(c);
                            }
                        }
                    }
                } else {
                    out.push('\\');
                    out.push(flag);
                }
            }
            b'0'..=b'7' => {
                let start = i;
                while i < b.len() && i - start < 3 && matches!(b[i], b'0'..=b'7') {
                    i += 1;
                }
                if let Ok(v) = u32::from_str_radix(&s[start..i], 8) {
                    if let Some(c) = char::from_u32(v & 0xFF) {
                        out.push(c);
                    }
                }
            }
            b'c' if i + 1 < b.len() => {
                i += 1;
                let ch = s[i..].chars().next().unwrap();
                i += ch.len_utf8();
                if let Some(c) = char::from_u32((ch as u32) & 0x1F) {
                    out.push(c);
                }
            }
            _ => {
                let ch = s[i..].chars().next().unwrap();
                i += ch.len_utf8();
                match ch {
                    'a' => out.push('\x07'),
                    'b' => out.push('\x08'),
                    'e' | 'E' => out.push('\x1b'),
                    'f' => out.push('\x0c'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'v' => out.push('\x0b'),
                    '\\' | '\'' | '"' | '?' => out.push(ch),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            }
        }
    }
    out
}

fn is_descriptor(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(inner) = s.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
        return !inner.is_empty() && inner.chars().all(|c| c.is_alphanumeric() || c == '_');
    }
    false
}

struct WordsCollector {
    operator: String,
    raw: Vec<String>,
    word: Vec<String>,
}

impl WordsCollector {
    fn new() -> Self {
        Self {
            operator: String::new(),
            raw: Vec::new(),
            word: Vec::new(),
        }
    }

    fn add(&mut self, raw: &str, word: &str) {
        self.raw.push(raw.to_string());
        self.word.push(word.to_string());
    }

    fn plain(&mut self, stage: &mut Stage, text: &str) -> Result<(), Unparsed> {
        let mut parts: Vec<&str> = Vec::new();
        let b = text.as_bytes();
        let mut i = 0;
        let mut seg_start = 0;
        while i < b.len() {
            if matches!(b[i], b' ' | b'\t' | b'\r') {
                parts.push(&text[seg_start..i]);
                while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r') {
                    i += 1;
                }
                seg_start = i;
            } else {
                i += 1;
            }
        }
        parts.push(&text[seg_start..]);

        let first = parts[0];
        if !first.is_empty() {
            self.add(first, first);
        }
        if parts.len() == 1 {
            return Ok(());
        }
        self.end(stage)?;
        let last = *parts.last().unwrap();
        let middle = &parts[1..parts.len() - 1];
        let mut mid_idx = 0;
        if !middle.is_empty() && !self.operator.is_empty() {
            let target = middle[0];
            self.add(target, target);
            self.end(stage)?;
            mid_idx = 1;
        }
        for &w in &middle[mid_idx..] {
            stage.words.push(w.to_string());
        }
        if !last.is_empty() {
            self.add(last, last);
        }
        Ok(())
    }

    fn redirect(&mut self, stage: &mut Stage, operator: &str) -> Result<(), Unparsed> {
        let joined_raw: String = self.raw.concat();
        if is_descriptor(&joined_raw) {
            self.raw.clear();
            self.word.clear();
        }
        self.end(stage)?;
        self.operator = operator.to_string();
        Ok(())
    }

    fn end(&mut self, stage: &mut Stage) -> Result<(), Unparsed> {
        if self.raw.is_empty() {
            return Ok(());
        }
        let raw: String = self.raw.concat();
        let word: String = self.word.concat();
        if self.operator.is_empty() {
            stage.words.push(word);
        } else if self.operator.contains('>') && raw.starts_with('!') {
            return Err(Unparsed("`>!` is an operator in some shells only".to_string()));
        } else {
            stage.redirects.push(Redirect {
                operator: self.operator.clone(),
                target: word,
                raw,
            });
        }
        self.raw.clear();
        self.word.clear();
        self.operator.clear();
        Ok(())
    }
}

fn is_joined(two: &str) -> bool {
    matches!(
        two,
        "$(" | "${" | "$[" | "$'" | "$\""
            | "<(" | "<<" | "<>" | "<&" | "<|"
            | ">(" | "><" | ">>" | ">&" | ">|"
            | "&(" | "&<" | "&>" | "&&" | "&|"
            | "|(" | "|<" | "|>" | "|&" | "||"
    )
}

fn is_after_definition(ch: Option<char>) -> bool {
    match ch {
        None => true,
        Some(c) => matches!(c, ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | ')' | '{' | '('),
    }
}

fn case_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bcase\s").unwrap())
}

fn match_plain(line: &str, i: usize) -> Option<usize> {
    let b = line.as_bytes();
    let mut j = i;
    while j < b.len() {
        match b[j] {
            b'\\' | b'\'' | b'"' | b'$' | b'`' | b'<' | b'>' | b';' | b'|' | b'&' | b'(' | b')'
            | b'#' | b'\n' => break,
            _ => j += 1,
        }
    }
    if j > i { Some(j) } else { None }
}

fn match_plain_expanded(line: &str, i: usize) -> Option<usize> {
    let b = line.as_bytes();
    let mut j = i;
    while j < b.len() {
        match b[j] {
            b'\\' | b'\'' | b'"' | b'$' | b'`' | b'}' => break,
            _ => j += 1,
        }
    }
    if j > i { Some(j) } else { None }
}

fn match_redirect(line: &str, i: usize) -> Option<&'static str> {
    let rest = &line[i..];
    for op in &["&>>", "&>", ">>", ">|", ">&", "<>", "<&", "<", ">"] {
        if rest.starts_with(op) {
            return Some(op);
        }
    }
    None
}

fn match_ansi_quote(line: &str, i: usize) -> Option<(usize, &str)> {
    if !line[i..].starts_with("$'") {
        return None;
    }
    let b = line.as_bytes();
    let mut j = i + 2;
    let body_start = j;
    while j < b.len() {
        if b[j] == b'\'' {
            return Some((j + 1, &line[body_start..j]));
        }
        if b[j] == b'\\' {
            j += 1;
            if j < b.len() {
                let ch = line[j..].chars().next().unwrap();
                j += ch.len_utf8();
            } else {
                return None;
            }
        } else {
            j += 1;
        }
    }
    None
}

fn match_backticks(line: &str, i: usize) -> Option<(usize, &str)> {
    if !line[i..].starts_with('`') {
        return None;
    }
    let b = line.as_bytes();
    let mut j = i + 1;
    let body_start = j;
    while j < b.len() {
        if b[j] == b'`' {
            return Some((j + 1, &line[body_start..j]));
        }
        if b[j] == b'\\' {
            j += 1;
            if j < b.len() {
                let ch = line[j..].chars().next().unwrap();
                j += ch.len_utf8();
            } else {
                return None;
            }
        } else {
            j += 1;
        }
    }
    None
}

fn match_arithmetic(line: &str, i: usize) -> Option<usize> {
    if !line[i..].starts_with("((") {
        return None;
    }
    let b = line.as_bytes();
    let mut j = i + 2;
    while j < b.len() {
        if b[j] == b')' && j + 1 < b.len() && b[j + 1] == b')' {
            return Some(j + 2);
        }
        if matches!(b[j], b'(' | b')' | b'\'' | b'"' | b'`' | b'\n') {
            return None;
        }
        j += 1;
    }
    None
}

/// Exact equivalent of `_HEREDOC = <<(-?)[ \t]*((?:[^\s\\'"`$;&|<>()]|\\.|'[^'\n]*'|"[^"\n]*")++)(?![$`]|\\\r?\n)`
fn match_heredoc(line: &str, i: usize) -> Option<(usize, bool, &str)> {
    if !line[i..].starts_with("<<") {
        return None;
    }
    let b = line.as_bytes();
    let mut j = i + 2;
    let tabs = if j < b.len() && b[j] == b'-' {
        j += 1;
        true
    } else {
        false
    };
    while j < b.len() && matches!(b[j], b' ' | b'\t') {
        j += 1;
    }
    let delim_start = j;
    while j < b.len() {
        match b[j] {
            b'\\' => {
                if j + 1 >= b.len() || b[j + 1] == b'\n' || (b[j + 1] == b'\r' && j + 2 < b.len() && b[j + 2] == b'\n') {
                    break;
                }
                let ch = line[j + 1..].chars().next().unwrap();
                j += 1 + ch.len_utf8();
            }
            b'\'' => {
                let mut k = j + 1;
                while k < b.len() && b[k] != b'\'' && b[k] != b'\n' {
                    k += 1;
                }
                if k < b.len() && b[k] == b'\'' {
                    j = k + 1;
                } else {
                    break;
                }
            }
            b'"' => {
                let mut k = j + 1;
                while k < b.len() && b[k] != b'"' && b[k] != b'\n' {
                    k += 1;
                }
                if k < b.len() && b[k] == b'"' {
                    j = k + 1;
                } else {
                    break;
                }
            }
            c if c.is_ascii_whitespace()
                || matches!(c, b'$' | b'`' | b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')') =>
            {
                break;
            }
            _ => {
                let ch = line[j..].chars().next().unwrap();
                if ch.is_whitespace() {
                    break;
                }
                j += ch.len_utf8();
            }
        }
    }
    if j == delim_start {
        return None;
    }
    // Lookahead: (?![$`]|\\\r?\n)
    if j < b.len() {
        if matches!(b[j], b'$' | b'`') {
            return None;
        }
        if line[j..].starts_with("\\\n") || line[j..].starts_with("\\\r\n") {
            return None;
        }
    }
    Some((j, tabs, &line[delim_start..j]))
}

struct PendingHeredoc {
    stage_idx: Option<(usize, usize)>, // (pipeline_idx, stage_idx) OR None for current stage
    delimiter: String,
    tabs: bool,
    literal: bool,
}

struct Parser<'a> {
    line: &'a str,
    pipelines: &'a mut Vec<Vec<Stage>>,
    depth: usize,
    steps: &'a mut usize,
    i: usize,
    out: Vec<String>,
    heredocs: Vec<PendingHeredoc>,
    bodies: Vec<String>,
}

impl<'a> Parser<'a> {
    fn new(
        line: &'a str,
        pipelines: &'a mut Vec<Vec<Stage>>,
        depth: usize,
        steps: &'a mut usize,
    ) -> Self {
        Self {
            line,
            pipelines,
            depth,
            steps,
            i: 0,
            out: Vec::new(),
            heredocs: Vec::new(),
            bodies: Vec::new(),
        }
    }

    fn step(&mut self) -> Result<(), Unparsed> {
        if *self.steps >= MAX_STEPS {
            return Err(Unparsed("too long to follow".to_string()));
        }
        *self.steps += 1;
        Ok(())
    }

    fn take(&mut self, end: usize) {
        self.out.push(self.line[self.i..end].to_string());
        self.i = end;
    }

    fn slice_two(&self) -> &str {
        let rest = &self.line[self.i..];
        let mut chars = rest.chars();
        let mut end = 0;
        if let Some(c1) = chars.next() {
            end += c1.len_utf8();
            if let Some(c2) = chars.next() {
                end += c2.len_utf8();
            }
        }
        &rest[..end]
    }

    fn char_at(&self, idx: usize) -> Option<char> {
        self.line.get(idx..)?.chars().next()
    }

    fn commands(&mut self, closer: &str, arithmetic: bool) -> Result<(), Unparsed> {
        let opened = self.out.len();
        let outer_heredocs = self.heredocs.len();
        let mut pipeline: Vec<Stage> = Vec::new();
        let mut stage = Stage::default();
        let mut mark = opened;
        let mut word = WordsCollector::new();
        let mut brackets = 0usize;

        let end_stage = |parser: &mut Self,
                         pipeline: &mut Vec<Stage>,
                         stage: &mut Stage,
                         word: &mut WordsCollector,
                         mark: &mut usize,
                         separator: &str,
                         ends_pipeline: bool|
         -> Result<(), Unparsed> {
            word.end(stage)?;
            let seg_text = parser.out[*mark..].concat();
            stage.text = seg_text.trim().to_string();
            if !pipeline.is_empty() && stage.text.is_empty() && separator != "\n" {
                return Err(Unparsed(
                    "some shells go on to the next command for what the pipe feeds".to_string(),
                ));
            }
            let pushed_stage = !stage.text.is_empty();
            if pushed_stage {
                let st_idx = pipeline.len();
                let pipe_idx = parser.pipelines.len();
                // Bind any pending heredocs referencing current stage (stage_idx == None)
                for h in &mut parser.heredocs {
                    if h.stage_idx.is_none() {
                        h.stage_idx = Some((pipe_idx, st_idx));
                    }
                }
                pipeline.push(std::mem::take(stage));
            } else {
                // Stage discarded; clear stage_idx = None if any? No, heredoc implies non-empty stage text (`<<E`)
                *stage = Stage::default();
            }
            if ends_pipeline && !pipeline.is_empty() {
                parser.pipelines.push(std::mem::take(pipeline));
            }
            parser.out.push(separator.to_string());
            parser.i += separator.len();
            *mark = parser.out.len();
            *word = WordsCollector::new();
            Ok(())
        };

        while self.i < self.line.len() {
            if let Some(end) = match_plain(self.line, self.i) {
                let chunk = &self.line[self.i..end];
                brackets = open_brackets(chunk, brackets);
                word.plain(&mut stage, chunk)?;
                self.take(end);
                continue;
            }
            self.step()?;
            let c = self.char_at(self.i).unwrap();
            let two = self.slice_two().to_string();
            let start = self.out.len();
            let in_math = arithmetic || brackets > 0;

            if c == ')' && !closer.is_empty() {
                let span = self.out[opened..].concat();
                if case_re().is_match(&span) {
                    return Err(Unparsed("`)` may end a case pattern".to_string()));
                }
                if self.heredocs.len() > outer_heredocs {
                    return Err(Unparsed(
                        "shells disagree on a heredoc body outside its `$(...)`".to_string(),
                    ));
                }
                end_stage(self, &mut pipeline, &mut stage, &mut word, &mut mark, ")", true)?;
                return Ok(());
            }
            if c == '#' && self.starts_word()? {
                if in_math {
                    return Err(Unparsed("`#` in arithmetic starts no comment".to_string()));
                }
                let end = self.line[self.i..]
                    .find('\n')
                    .map(|off| self.i + off)
                    .unwrap_or(self.line.len());
                stage.comment = self.line[self.i..end].to_string();
                self.i = end;
            } else if two == "<<" {
                self.here(&mut stage, &mut word, in_math)?;
            } else if (matches!(c, '<' | '>') && two != "<(" && two != ">(") || two == "&>" {
                let op = match_redirect(self.line, self.i).unwrap();
                word.redirect(&mut stage, op)?;
                self.take(self.i + op.len());
            } else if c == '|' && two != "||" {
                let sep = if two == "|&" { "|&" } else { "|" };
                end_stage(self, &mut pipeline, &mut stage, &mut word, &mut mark, sep, false)?;
            } else if c == '\n' {
                let after_pipe =
                    !pipeline.is_empty() && self.out[mark..].concat().trim().is_empty();
                end_stage(
                    self,
                    &mut pipeline,
                    &mut stage,
                    &mut word,
                    &mut mark,
                    "\n",
                    !after_pipe,
                )?;
                self.read_bodies(&mut pipeline)?;
            } else if matches!(c, ';' | '&' | '|' | ')') {
                let mut buf = [0u8; 4];
                let sep = c.encode_utf8(&mut buf);
                end_stage(self, &mut pipeline, &mut stage, &mut word, &mut mark, sep, true)?;
            } else {
                if two == "()" {
                    let mut before = stage.words.clone();
                    before.extend(word.raw.iter().cloned());
                    self.check_definition(&before)?;
                }
                self.piece(&mut stage, arithmetic, in_math)?;
                let raw = self.out[start..].concat();
                if !raw.is_empty() {
                    let dropped = raw == "$" && self.line[self.i..].starts_with('"');
                    let unq = if dropped { String::new() } else { unquote(&raw) };
                    word.add(&raw, &unq);
                }
            }
        }
        if !closer.is_empty() || !self.heredocs.is_empty() {
            return Err(Unparsed("the line is cut".to_string()));
        }
        end_stage(self, &mut pipeline, &mut stage, &mut word, &mut mark, "", true)?;
        Ok(())
    }

    fn piece(&mut self, stage: &mut Stage, arithmetic: bool, in_math: bool) -> Result<(), Unparsed> {
        let c = self.char_at(self.i).unwrap();
        let two = self.slice_two().to_string();
        if c == '\\' && matches!(two.get(1..), Some(";" | "|" | "&")) {
            return Err(Unparsed(
                "an argument, or a separator where `\\` is a path separator (`dir C:\\&x`)".to_string(),
            ));
        }
        if arithmetic && (c == '\'' || two == "$'") {
            return Err(Unparsed("a single quote in arithmetic does not quote".to_string()));
        }
        if two == "$[" {
            return Err(Unparsed("`$[` is arithmetic in some shells only".to_string()));
        }
        if c == '\\' {
            self.escape()?;
        } else if two == "$'" {
            self.ansi_quote()?;
        } else if c == '\'' || c == '"' {
            self.quote(stage)?;
        } else if c == '$' || c == '`' {
            self.expansion(stage, !arithmetic)?;
        } else if c == '(' {
            if two == "((" && !in_math {
                return Err(Unparsed(
                    "`((` is arithmetic in some shells, two subshells in others".to_string(),
                ));
            }
            self.parens(stage, in_math)?;
        } else {
            self.take(self.i + c.len_utf8());
        }
        Ok(())
    }

    fn check_definition(&self, before: &[String]) -> Result<(), Unparsed> {
        let after = self.line.get(self.i + 2..).and_then(|s| s.chars().next());
        if !is_after_definition(after)
            || (before.len() > 1 && !DECLARE.contains(&before[0].as_str()))
        {
            return Err(Unparsed("shells disagree on what `()` defines".to_string()));
        }
        Ok(())
    }

    fn starts_word(&self) -> Result<bool, Unparsed> {
        let before = self.out.last().map(|s| s.as_str()).unwrap_or("\n");
        if before.ends_with(')') {
            return Err(Unparsed(
                "`#` after `)` is a comment after a subshell, text after a substitution".to_string(),
            ));
        }
        let last_ch = before.chars().last();
        Ok(matches!(last_ch, Some(' ' | '\t' | '\n' | ';' | '|' | '&' | '('))
            && !before.starts_with('\\'))
    }

    fn ansi_quote(&mut self) -> Result<(), Unparsed> {
        let Some((end, body)) = match_ansi_quote(self.line, self.i) else {
            return Err(Unparsed(
                "unclosed, or a quote that ends earlier where `$'` is no operator".to_string(),
            ));
        };
        if body.replace("\\\\", "").contains("\\'") {
            return Err(Unparsed(
                "unclosed, or a quote that ends earlier where `$'` is no operator".to_string(),
            ));
        }
        self.take(end);
        Ok(())
    }

    fn escape(&mut self) -> Result<(), Unparsed> {
        if self.line[self.i..].starts_with("\\\n") {
            self.i += 2;
            let prev = self
                .out
                .last()
                .and_then(|s| s.chars().last())
                .map(|c| c.to_string())
                .unwrap_or_default();
            let next = self
                .line
                .get(self.i..)
                .and_then(|s| s.chars().next())
                .map(|c| c.to_string())
                .unwrap_or_default();
            let pair = format!("{}{}", prev, next);
            if is_joined(&pair) {
                return Err(Unparsed("an operator cut by a continued line".to_string()));
            }
        } else if self.line[self.i..].starts_with("\\\r\n") {
            self.i += 3;
        } else {
            let next_len = self
                .line
                .get(self.i + 1..)
                .and_then(|s| s.chars().next())
                .map(|c| c.len_utf8())
                .unwrap_or(0);
            self.take(self.i + 1 + next_len);
        }
        Ok(())
    }

    fn quote(&mut self, stage: &mut Stage) -> Result<(), Unparsed> {
        if self.line[self.i..].starts_with('\'') {
            let Some(off) = self.line[self.i + 1..].find('\'') else {
                return Err(Unparsed("unclosed quote".to_string()));
            };
            self.take(self.i + 1 + off + 1);
            Ok(())
        } else {
            self.take(self.i + 1);
            self.expanded(stage, '"', false)
        }
    }

    fn expanded(&mut self, stage: &mut Stage, closer: char, bare: bool) -> Result<(), Unparsed> {
        let mut subscript = false;
        while self.i < self.line.len() {
            if let Some(end) = match_plain_expanded(self.line, self.i) {
                if self.line[self.i..end].contains('[') {
                    subscript = true;
                }
                self.take(end);
                continue;
            }
            self.step()?;
            let c = self.char_at(self.i).unwrap();
            if closer != '\0' && c == closer {
                self.take(self.i + c.len_utf8());
                return Ok(());
            }
            if c == '\\' {
                self.escape()?;
            } else if closer == '}' && (c == '\'' || c == '"' || self.line[self.i..].starts_with("$'")) {
                if !bare || (subscript && c != '"') {
                    return Err(Unparsed(
                        "shells disagree on quotes in a quoted `${...}` or a subscript".to_string(),
                    ));
                }
                if c == '$' {
                    self.ansi_quote()?;
                } else {
                    self.quote(stage)?;
                }
            } else if c == '$' || c == '`' {
                self.expansion(stage, bare)?;
            } else {
                self.take(self.i + c.len_utf8());
            }
        }
        if closer != '\0' {
            return Err(Unparsed("unclosed quote or brace".to_string()));
        }
        Ok(())
    }

    fn expansion(&mut self, stage: &mut Stage, bare: bool) -> Result<(), Unparsed> {
        if self.line[self.i..].starts_with("$(") {
            self.take(self.i + 1);
            self.parens(stage, false)?;
        } else if self.line[self.i..].starts_with("${") {
            self.take(self.i + 2);
            if self.depth >= MAX_DEPTH {
                return Err(Unparsed("nested too deep".to_string()));
            }
            self.depth += 1;
            let res = self.expanded(stage, '}', bare);
            self.depth -= 1;
            res?;
        } else if let Some((end, body)) = match_backticks(self.line, self.i) {
            let inner = unescape_backtick(body, bare);
            stage.live.push(inner.clone());
            if self.depth >= MAX_DEPTH {
                return Err(Unparsed("nested too deep".to_string()));
            }
            let sub_bodies = {
                let mut sub = Parser::new(&inner, self.pipelines, self.depth + 1, self.steps);
                sub.commands("", false)?;
                sub.bodies
            };
            stage.bodies.extend(sub_bodies.iter().cloned());
            self.bodies.extend(sub_bodies);
            self.take(end);
        } else {
            let c = self.char_at(self.i).unwrap();
            self.take(self.i + c.len_utf8());
        }
        Ok(())
    }

    fn parens(&mut self, stage: &mut Stage, arithmetic: bool) -> Result<(), Unparsed> {
        if let Some(end) = match_arithmetic(self.line, self.i) {
            self.take(end);
            return Ok(());
        }
        let substitution = self.i > 0
            && matches!(self.line.as_bytes()[self.i - 1], b'$' | b'<' | b'>' | b'=');
        let arith = arithmetic || self.line[self.i..].starts_with("((");
        let start = self.i;
        let mark = self.out.len();
        let waiting = !self.heredocs.is_empty();
        let bodies_before = self.bodies.len();
        self.take(self.i + 1);
        if self.depth >= MAX_DEPTH {
            return Err(Unparsed("nested too deep".to_string()));
        }
        self.depth += 1;
        let res = self.commands(")", arith);
        self.depth -= 1;
        res?;
        if waiting && self.line[start..self.i].contains('\n') {
            return Err(Unparsed(
                "shells disagree on where a heredoc before a substitution starts".to_string(),
            ));
        }
        stage.bodies.extend(self.bodies[bodies_before..].iter().cloned());
        if substitution {
            stage.live.push(self.out[mark..].concat());
        }
        Ok(())
    }

    fn here(&mut self, stage: &mut Stage, word: &mut WordsCollector, in_math: bool) -> Result<(), Unparsed> {
        if self.line[self.i..].starts_with("<<<") {
            word.redirect(stage, "<<<")?;
            self.take(self.i + 3);
            return Ok(());
        }
        let Some((end, tabs, raw_delim)) = match_heredoc(self.line, self.i) else {
            return Err(Unparsed("`<<` may be a shift".to_string()));
        };
        if in_math {
            return Err(Unparsed("`<<` may be a shift".to_string()));
        }
        let delimiter = unquote_heredoc_delim(raw_delim);
        let literal = delimiter != raw_delim;
        self.heredocs.push(PendingHeredoc {
            stage_idx: None,
            delimiter: delimiter.clone(),
            tabs,
            literal,
        });
        word.redirect(stage, "<<")?;
        word.add(raw_delim, &delimiter);
        word.end(stage)?;
        self.take(end);
        Ok(())
    }

    fn read_bodies(&mut self, current_pipeline: &mut [Stage]) -> Result<(), Unparsed> {
        let pending = std::mem::take(&mut self.heredocs);
        for (n, h) in pending.into_iter().enumerate() {
            if n > 0 {
                self.i += 1; // newline after previous delimiter
            }
            let (end, after) = self.body_end(&h.delimiter, h.tabs)?;
            let body = self.line[self.i..end].to_string();
            self.i = after;
            self.bodies.push(body.clone());

            let mut extra_bodies: Vec<String> = Vec::new();
            let mut extra_live: Vec<String> = Vec::new();
            if !h.literal {
                check_continued(&body, &h.delimiter, h.tabs)?;
                if self.depth >= MAX_DEPTH {
                    return Err(Unparsed("nested too deep".to_string()));
                }
                let mut dummy_stage = Stage::default();
                let sub_bodies = {
                    let mut sub = Parser::new(&body, self.pipelines, self.depth + 1, self.steps);
                    sub.expanded(&mut dummy_stage, '\0', false)?;
                    sub.bodies
                };
                extra_bodies.extend(dummy_stage.bodies);
                extra_live.extend(dummy_stage.live);
                self.bodies.extend(sub_bodies);
            }

            if let Some((pipe_idx, st_idx)) = h.stage_idx {
                let target_stage = if pipe_idx < self.pipelines.len() {
                    self.pipelines.get_mut(pipe_idx).and_then(|p| p.get_mut(st_idx))
                } else {
                    current_pipeline.get_mut(st_idx)
                };
                if let Some(st) = target_stage {
                    st.bodies.push(body);
                    st.bodies.extend(extra_bodies);
                    st.live.extend(extra_live);
                }
            }
        }
        Ok(())
    }

    fn body_end(&self, delimiter: &str, tabs: bool) -> Result<(usize, usize), Unparsed> {
        if delimiter.is_empty() {
            return Err(Unparsed("heredoc without an end".to_string()));
        }
        let mut search_from = self.i;
        let bytes = self.line.as_bytes();
        while search_from <= self.line.len() {
            let Some(rel) = self.line[search_from..].find(delimiter) else {
                break;
            };
            let at = search_from + rel;
            let mut start = at;
            let end = at + delimiter.len();
            while tabs && start > self.i && bytes[start - 1] == b'\t' {
                start -= 1;
            }
            if start > self.i && bytes[start - 1] != b'\n' {
                search_from = at + 1;
                continue;
            }
            match bytes.get(end) {
                None | Some(b'\n') => return Ok((start, end)),
                Some(b')') => {
                    return Err(Unparsed(
                        "shells disagree on a delimiter followed by `)`".to_string(),
                    ));
                }
                _ => {
                    search_from = at + 1;
                }
            }
        }
        Err(Unparsed("heredoc without an end".to_string()))
    }
}

fn unescape_backtick(s: &str, bare: bool) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(&nxt) = chars.peek() {
                let is_esc = if bare {
                    matches!(nxt, '\\' | '`' | '$')
                } else {
                    matches!(nxt, '\\' | '`' | '$' | '"')
                };
                if is_esc {
                    out.push(nxt);
                    chars.next();
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

fn unquote_heredoc_delim(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(nxt) = chars.next() {
                    out.push(nxt);
                }
            }
            '\'' | '"' => {}
            other => out.push(other),
        }
    }
    out
}

fn check_continued(body: &str, delimiter: &str, tabs: bool) -> Result<(), Unparsed> {
    if !body.contains("\\\n") {
        return Ok(());
    }
    let mut joined = String::with_capacity(body.len());
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(&nxt) = chars.peek() {
                if nxt == '\n' {
                    chars.next();
                    continue;
                }
                joined.push('\\');
                joined.push(nxt);
                chars.next();
                continue;
            }
        }
        joined.push(c);
    }
    let check_str = if tabs {
        joined.replace('\t', "")
    } else {
        joined.clone()
    };
    if !joined.ends_with('\n') || check_str.split('\n').any(|l| l == delimiter) {
        return Err(Unparsed(
            "shells disagree on a heredoc delimiter on a continued line".to_string(),
        ));
    }
    Ok(())
}
