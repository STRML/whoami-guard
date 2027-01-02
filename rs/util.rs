use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn home_dir() -> PathBuf {
    if let Ok(h) = env::var("HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    if let Ok(h) = env::var("USERPROFILE") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    PathBuf::from(".")
}

pub fn egress_home() -> PathBuf {
    if let Ok(h) = env::var("EGRESS_GUARD_HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    home_dir().join(".egress-guard")
}

pub fn expanduser(p: &str) -> PathBuf {
    if p == "~" {
        return home_dir();
    }
    if let Some(rest) = p.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    PathBuf::from(p)
}

pub fn expanduser_str(p: &str) -> String {
    expanduser(p).to_string_lossy().into_owned()
}

pub fn path_join_str(base: &str, child: &str) -> String {
    let c = Path::new(child);
    if c.is_absolute() {
        child.to_string()
    } else {
        Path::new(base).join(c).to_string_lossy().into_owned()
    }
}

pub fn random_hex(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut buf).is_ok() {
            return hex_encode(&buf);
        }
    }
    // Fallback PRNG seeded from time + pid
    let mut hasher = Sha256::new();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    let mut out = Vec::with_capacity(n_bytes);
    let mut ctr: u64 = 0;
    while out.len() < n_bytes {
        let mut h = hasher.clone();
        h.update(ctr.to_le_bytes());
        out.extend_from_slice(&h.finalize());
        ctr += 1;
    }
    hex_encode(&out[..n_bytes])
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_encode(&h.finalize())
}

pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k[..32].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex_encode(&outer.finalize())
}

/// Exact Python `json.dumps(val, sort_keys=True)` compatible formatting:
/// `", "` and `": "` separators, sorted object keys, ASCII escaping for non-ASCII chars.
pub fn py_json_dumps_sorted(val: &serde_json::Value) -> String {
    let mut out = String::new();
    write_py_json(val, &mut out);
    out
}

fn write_py_json(val: &serde_json::Value, out: &mut String) {
    match val {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => out.push_str(&n.to_string()),
        serde_json::Value::String(s) => write_py_json_str(s, out),
        serde_json::Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_py_json(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            out.push('{');
            let sorted: BTreeMap<&str, &serde_json::Value> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_py_json_str(k, out);
                out.push_str(": ");
                write_py_json(v, out);
            }
            out.push('}');
        }
    }
}

fn write_py_json_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xFFFF {
                    out.push_str(&format!("\\u{:04x}", cp));
                } else {
                    let v = cp - 0x10000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", hi, lo));
                }
            }
        }
    }
    out.push('"');
}

/// Exact Unicode General Category Cf (Format) characters.
#[inline]
pub fn is_cf_format_char(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

#[inline]
pub fn is_combining_char(c: char) -> bool {
    unicode_normalization::char::canonical_combining_class(c) != 0
}

pub fn url_unquote(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    url_unquote_inner(s, false)
}

pub fn url_unquote_plus(s: &str) -> String {
    if !s.contains('%') && !s.contains('+') {
        return s.to_string();
    }
    url_unquote_inner(s, true)
}

fn url_unquote_inner(s: &str, plus_as_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(b'%');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn html_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some((decoded, consumed)) = parse_html_entity(&s[i..]) {
                out.push_str(&decoded);
                i += consumed;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_html_entity(s: &str) -> Option<(String, usize)> {
    let rest = s.strip_prefix('&')?;
    if let Some(num) = rest.strip_prefix('#') {
        let (hex, digits_start) = if let Some(h) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
            (true, h)
        } else {
            (false, num)
        };
        let end = digits_start
            .bytes()
            .take_while(|&b| if hex { b.is_ascii_hexdigit() } else { b.is_ascii_digit() })
            .count();
        if end == 0 {
            return None;
        }
        let digits = &digits_start[..end];
        let after = &digits_start[end..];
        let semi = if after.starts_with(';') { 1 } else { 0 };
        let val = u32::from_str_radix(digits, if hex { 16 } else { 10 }).ok()?;
        let ch = char::from_u32(val).unwrap_or('\u{FFFD}');
        let consumed = 2 + (if hex { 1 } else { 0 }) + end + semi;
        return Some((ch.to_string(), consumed));
    }
    let end = rest.bytes().take_while(|b| b.is_ascii_alphanumeric()).count();
    if end == 0 || end > 32 {
        return None;
    }
    let name = &rest[..end];
    let has_semi = rest.as_bytes().get(end) == Some(&b';');
    let mapped = match (name, has_semi) {
        ("amp", _) => "&",
        ("AMP", _) => "&",
        ("lt", _) => "<",
        ("LT", _) => "<",
        ("gt", _) => ">",
        ("GT", _) => ">",
        ("quot", _) => "\"",
        ("QUOT", _) => "\"",
        ("apos", true) => "'",
        ("nbsp", _) => "\u{00a0}",
        ("commat", true) => "@",
        ("period", true) => ".",
        ("sol", true) => "/",
        ("colon", true) => ":",
        ("plus", true) => "+",
        ("lowbar", true) => "_",
        ("hyphen", true) | ("dash", true) => "-",
        ("num", true) => "#",
        ("percnt", true) => "%",
        ("quest", true) => "?",
        ("equals", true) => "=",
        ("lpar", true) => "(",
        ("rpar", true) => ")",
        ("lsqb", true) => "[",
        ("rsqb", true) => "]",
        ("lcub", true) => "{",
        ("rcub", true) => "}",
        ("semi", true) => ";",
        ("comma", true) => ",",
        ("excl", true) => "!",
        ("dollar", true) => "$",
        ("ast", true) => "*",
        ("bsol", true) => "\\",
        ("grave", true) => "`",
        ("tilde", true) => "~",
        ("verbar", true) => "|",
        ("copy", _) => "©",
        ("reg", _) => "®",
        ("uuml", _) => "ü",
        ("Uuml", _) => "Ü",
        ("ouml", _) => "ö",
        ("Ouml", _) => "Ö",
        ("auml", _) => "ä",
        ("Auml", _) => "Ä",
        ("szlig", _) => "ß",
        ("eacute", _) => "é",
        ("Eacute", _) => "É",
        ("lstrok", true) => "ł",
        ("Lstrok", true) => "Ł",
        ("sacute", true) => "ś",
        ("Sacute", true) => "Ś",
        ("nacute", true) => "ń",
        ("Nacute", true) => "Ń",
        ("cacute", true) => "ć",
        ("Cacute", true) => "Ć",
        ("zacute", true) => "ź",
        ("zdot", true) => "ż",
        ("aogon", true) => "ą",
        ("eogon", true) => "ę",
        ("oacute", _) => "ó",
        ("Oacute", _) => "Ó",
        _ => return None,
    };
    let consumed = 1 + end + if has_semi { 1 } else { 0 };
    Some((mapped.to_string(), consumed))
}

pub fn shlex_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    if s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-')
    }) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

pub fn shlex_join(args: &[String]) -> String {
    args.iter().map(|s| shlex_quote(s)).collect::<Vec<_>>().join(" ")
}

/// Exact Python `fnmatch.fnmatchcase` glob matching (`*`, `?`, `[seq]`, `[!seq]`).
pub fn fnmatchcase(name: &str, pat: &str) -> bool {
    let n: Vec<char> = name.chars().collect();
    let p: Vec<char> = pat.chars().collect();
    fnmatch_rec(&n, &p)
}

fn fnmatch_rec(n: &[char], p: &[char]) -> bool {
    let (mut ni, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ni: usize = 0;

    while ni < n.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    star_pi = Some(pi);
                    pi += 1;
                    star_ni = ni;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, next_pi)) = match_char_class(n[ni], &p[pi..]) {
                        if matched {
                            pi += next_pi;
                            ni += 1;
                            continue;
                        }
                    } else if n[ni] == '[' {
                        pi += 1;
                        ni += 1;
                        continue;
                    }
                }
                c if c == n[ni] => {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ni += 1;
            ni = star_ni;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(c: char, pat: &[char]) -> Option<(bool, usize)> {
    // pat[0] == '['
    let mut j = 1;
    if j >= pat.len() {
        return None;
    }
    let negate = if pat[j] == '!' {
        j += 1;
        true
    } else {
        false
    };
    if j < pat.len() && pat[j] == ']' {
        j += 1;
    }
    while j < pat.len() && pat[j] != ']' {
        j += 1;
    }
    if j >= pat.len() {
        return None;
    }
    let start = if negate { 2 } else { 1 };
    let body = &pat[start..j];
    let mut k = 0;
    let mut found = false;
    while k < body.len() {
        if k + 2 < body.len() && body[k + 1] == '-' {
            let lo = body[k];
            let hi = body[k + 2];
            if lo <= c && c <= hi {
                found = true;
            }
            k += 3;
        } else {
            if body[k] == c {
                found = true;
            }
            k += 1;
        }
    }
    Some((if negate { !found } else { found }, j + 1))
}

#[inline]
pub fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

#[inline]
pub fn is_printable_py(c: char) -> bool {
    if c.is_ascii() {
        matches!(c as u8, 0x20..=0x7E)
    } else {
        !c.is_control() && !is_cf_format_char(c)
    }
}
