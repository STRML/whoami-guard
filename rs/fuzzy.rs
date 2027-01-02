use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

use crate::util::{is_cf_format_char, is_combining_char, url_unquote};

fn map_confusable(c: char) -> &'static str {
    match c {
        'а' => "a", 'в' => "b", 'е' => "e", 'ё' => "e", 'к' => "k", 'м' => "m", 'н' => "h",
        'о' => "o", 'р' => "p", 'с' => "c", 'т' => "t", 'у' => "y", 'х' => "x", 'і' => "i",
        'ї' => "i", 'ј' => "j", 'ѕ' => "s", 'ԁ' => "d", 'һ' => "h", 'ӏ' => "l", 'ԛ' => "q",
        'ԝ' => "w",
        'А' => "A", 'В' => "B", 'Е' => "E", 'К' => "K", 'М' => "M", 'Н' => "H", 'О' => "O",
        'Р' => "P", 'С' => "C", 'Т' => "T", 'У' => "Y", 'Х' => "X", 'І' => "I", 'Ј' => "J",
        'Ѕ' => "S", 'Ԁ' => "D", 'Һ' => "H",
        'α' => "a", 'β' => "b", 'ε' => "e", 'ι' => "i", 'κ' => "k", 'ν' => "v", 'ο' => "o",
        'ρ' => "p", 'υ' => "u", 'χ' => "x",
        'Α' => "A", 'Β' => "B", 'Ε' => "E", 'Ζ' => "Z", 'Η' => "H", 'Ι' => "I", 'Κ' => "K",
        'Μ' => "M", 'Ν' => "N", 'Ο' => "O", 'Ρ' => "P", 'Τ' => "T", 'Υ' => "Y", 'Χ' => "X",
        'ł' => "l", 'Ł' => "L", 'ø' => "o", 'Ø' => "O", 'ß' => "ss", 'đ' => "d", 'Đ' => "D",
        'æ' => "ae", 'Æ' => "AE", 'œ' => "oe", 'Œ' => "OE", 'ı' => "i",
        _ => "",
    }
}

fn map_leet(c: char) -> char {
    match c {
        '0' => 'o', '1' => 'l', '3' => 'e', '4' => 'a', '5' => 's', '7' => 't', '8' => 'b', '$' => 's',
        _ => c,
    }
}

fn expand_german(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            'ä' => out.push_str("ae"),
            'ö' => out.push_str("oe"),
            'ü' => out.push_str("ue"),
            'Ä' => out.push_str("AE"),
            'Ö' => out.push_str("OE"),
            'Ü' => out.push_str("UE"),
            _ => out.push(c),
        }
    }
    out
}

pub fn clean(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let mut step1 = String::with_capacity(s.len());
    for c in s.nfkc() {
        if is_cf_format_char(c) {
            continue;
        }
        let m = map_confusable(c);
        if !m.is_empty() {
            step1.push_str(m);
        } else {
            step1.push(c);
        }
    }
    let mut out = String::with_capacity(step1.len());
    for c in step1.nfkd() {
        if !is_combining_char(c) {
            out.push(c);
        }
    }
    out
}

const RULES: &[(&str, &str)] = &[
    ("tsch", "c"), ("sch", "s"), ("chr", "kr"), ("szcz", "sc"), ("ch", "h"), ("sz", "s"),
    ("sh", "s"), ("cz", "c"), ("tz", "c"), ("ts", "c"), ("ck", "k"), ("ph", "f"), ("th", "t"),
    ("dt", "t"), ("rz", "z"), ("ue", "u"), ("oe", "o"), ("ae", "a"), ("ie", "i"), ("w", "v"),
    ("y", "i"), ("q", "k"), ("x", "ks"),
];

pub fn key(word: &str) -> String {
    let w = clean(&expand_german(word)).to_lowercase();
    let mut trans = String::with_capacity(w.len());
    let mut i = 0;
    while i < w.len() {
        let rest = &w[i..];
        let mut matched = false;
        for &(pat, rep) in RULES {
            if rest.starts_with(pat) {
                trans.push_str(rep);
                i += pat.len();
                matched = true;
                break;
            }
        }
        if !matched {
            let ch = rest.chars().next().unwrap();
            trans.push(ch);
            i += ch.len_utf8();
        }
    }
    // Collapse consecutive identical characters: re.sub(r"(.)\1+", r"\1", w)
    let mut out = String::with_capacity(trans.len());
    let mut prev: Option<char> = None;
    for c in trans.chars() {
        if Some(c) != prev {
            out.push(c);
            prev = Some(c);
        }
    }
    out
}

pub fn osa(a: &str, b: &str, limit: usize) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    let alen = av.len();
    let blen = bv.len();
    if alen.abs_diff(blen) > limit {
        return limit + 1;
    }
    let mut prev2: Vec<usize> = vec![0usize; blen + 1];
    let mut prev: Vec<usize> = (0..=blen).collect();
    let mut cur = vec![0usize; blen + 1];

    for i in 1..=alen {
        cur[0] = i;
        let mut row_min = i;
        for j in 1..=blen {
            let cost = usize::from(av[i - 1] != bv[j - 1]);
            let mut val = (prev[j] + 1)
                .min(cur[j - 1] + 1)
                .min(prev[j - 1] + cost);
            if i > 1 && j > 1 && av[i - 1] == bv[j - 2] && av[i - 2] == bv[j - 1] {
                val = val.min(prev2[j - 2] + 1);
            }
            cur[j] = val;
            if val < row_min {
                row_min = val;
            }
        }
        if row_min > limit {
            return limit + 1;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[blen]
}

#[inline]
fn budget(n: usize) -> usize {
    if n < 5 {
        0
    } else if n < 9 {
        1
    } else {
        2
    }
}

pub fn close(token_key: &str, part_key: &str, inflect: usize, raw_len: usize) -> bool {
    let tlen = token_key.chars().count();
    let plen = part_key.chars().count();
    if plen == 0 || tlen < 3 {
        return false;
    }
    let b = budget(plen.max(raw_len)).min(plen.saturating_sub(3));
    if token_key != part_key && token_key.starts_with(part_key) {
        return inflect > 0 && plen >= 5 && tlen - plen <= inflect;
    }
    if osa(token_key, part_key, b) <= b {
        return true;
    }
    if inflect > 0 && plen >= 5 && tlen > plen && tlen - plen <= inflect {
        let prefix: String = token_key.chars().take(plen).collect();
        return osa(&prefix, part_key, b) <= b;
    }
    false
}

/// Split an ASCII `[A-Za-z0-9$]+` run using exact equivalent of `_CAMEL = [A-Z]?[a-z0-9$]+|[A-Z0-9$]+(?![a-z])`.
fn split_camel(run: &str) -> Vec<&str> {
    let b = run.as_bytes();
    let n = b.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        // Branch 1: [A-Z]?[a-z0-9$]+
        let mut j = i;
        if b[j].is_ascii_uppercase() && j + 1 < n && is_lower_num_dollar(b[j + 1]) {
            j += 1;
            while j < n && is_lower_num_dollar(b[j]) {
                j += 1;
            }
            out.push(&run[i..j]);
            i = j;
            continue;
        }
        if is_lower_num_dollar(b[j]) {
            while j < n && is_lower_num_dollar(b[j]) {
                j += 1;
            }
            out.push(&run[i..j]);
            i = j;
            continue;
        }
        // Branch 2: [A-Z0-9$]+(?![a-z])
        if is_upper_num_dollar(b[j]) {
            let mut k = j;
            while k < n && is_upper_num_dollar(b[k]) {
                k += 1;
            }
            // If followed by [a-z], backtrack 1 char if k - j > 1 (since (?![a-z]) must hold)
            if k < n && b[k].is_ascii_lowercase() {
                if k - j > 1 {
                    k -= 1;
                    out.push(&run[i..k]);
                    i = k;
                    continue;
                }
            } else if k > j {
                out.push(&run[i..k]);
                i = k;
                continue;
            }
        }
        i += 1;
    }
    if out.is_empty() && !run.is_empty() {
        out.push(run);
    }
    out
}

#[inline]
fn is_lower_num_dollar(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'$'
}

#[inline]
fn is_upper_num_dollar(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'$'
}

pub fn words(text: &str) -> Vec<(String, String)> {
    let cleaned = clean(text);
    let b = cleaned.as_bytes();
    let n = b.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        if !(b[i].is_ascii_alphanumeric() || b[i] == b'$') {
            i += 1;
            continue;
        }
        let start = i;
        while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'$') {
            i += 1;
        }
        let run = &cleaned[start..i];
        for w in split_camel(run) {
            let letters = w.bytes().filter(|c| c.is_ascii_alphabetic()).count();
            if letters < 2 {
                continue;
            }
            let w2 = if letters < w.len() {
                if letters < 3 {
                    continue;
                }
                w.chars().map(map_leet).collect::<String>()
            } else {
                w.to_string()
            };
            out.push((w.to_string(), key(&w2)));
        }
    }
    out
}

#[inline]
fn is_local_ch(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '.' | '+' | '-')
}

#[inline]
fn is_domain_ch(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-')
}

pub fn find_emails(text: &str) -> Vec<String> {
    if !text.contains('@') {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (a, _) in text.match_indices('@') {
        // Expand up to 64 chars to the left
        let left_slice = &text[..a];
        let mut char_count = 0;
        let mut start_byte = a;
        for (idx, c) in left_slice.char_indices().rev() {
            if char_count >= 64 || !is_local_ch(c) {
                break;
            }
            start_byte = idx;
            char_count += 1;
        }
        let local = text[start_byte..a].trim_start_matches('.');
        if local.is_empty() {
            continue;
        }
        // Match domain to the right, up to 253 chars
        let right_slice = &text[a + 1..];
        let mut labels: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut total_chars = 0;
        for c in right_slice.chars() {
            if total_chars >= 253 {
                break;
            }
            if c == '.' {
                if cur.is_empty() || labels.len() >= 8 {
                    break;
                }
                labels.push(std::mem::take(&mut cur));
                total_chars += 1;
            } else if is_domain_ch(c) && cur.chars().count() < 63 {
                cur.push(c);
                total_chars += 1;
            } else {
                break;
            }
        }
        if !cur.is_empty() {
            labels.push(cur);
        }
        while labels.len() > 1 {
            let last = labels.last().unwrap();
            if last.len() >= 2 && last.bytes().all(|b| b.is_ascii_alphabetic()) {
                break;
            }
            labels.pop();
        }
        if labels.len() > 1 {
            out.push(format!("{}@{}", local, labels.join(".")));
        }
    }
    out
}

fn email_key(e: &str, leet: bool) -> String {
    let cl = clean(e).to_lowercase();
    let (local_raw, domain) = match cl.split_once('@') {
        Some((l, d)) => (l, d),
        None => (cl.as_str(), ""),
    };
    let base = local_raw.split_once('+').map(|(b, _)| b).unwrap_or(local_raw);
    let mut local: String = base
        .chars()
        .filter(|c| !matches!(c, '.' | '_' | '+' | '-'))
        .collect();
    if leet {
        local = local.chars().map(map_leet).collect();
    }
    format!("{}@{}", local, domain)
}

pub fn fuzzy_hits(
    text: &str,
    emails: &[String],
    names: &[String],
    first_alone: bool,
    extra: &[String],
    guessed: &[String],
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let ws = words(text);

    for x in extra {
        let xk: Vec<String> = words(x).into_iter().map(|(_, k)| k).collect();
        if xk.is_empty() || xk.iter().map(|k| k.chars().count()).sum::<usize>() < 5 {
            continue;
        }
        if ws.len() >= xk.len() {
            for i in 0..=(ws.len() - xk.len()) {
                if (0..xk.len()).all(|j| close(&ws[i + j].1, &xk[j], 0, 0)) {
                    let matched = ws[i..i + xk.len()]
                        .iter()
                        .map(|(w, _)| w.as_str())
                        .collect::<Vec<_>>()
                        .join(" ");
                    out.push(("extra-fuzzy".to_string(), matched));
                    break;
                }
            }
        }
    }

    for (is_guessed, n) in names
        .iter()
        .map(|s| (false, s))
        .chain(guessed.iter().map(|s| (true, s)))
    {
        let parts: Vec<&str> = n.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let first = parts[0];
        let last = parts[parts.len() - 1];
        let fk = key(first);
        let lk = key(last);
        let fn_len = clean(first).chars().count();
        let ln_len = clean(last).chars().count();
        let mut matched_full = false;
        for (i, (w, k)) in ws.iter().enumerate() {
            let nxt = ws.get(i + 1).map(|(_, nk)| nk.as_str()).unwrap_or("");
            if (close(k, &fk, 3, fn_len) && close(nxt, &lk, 4, ln_len))
                || (close(k, &lk, 4, ln_len) && close(nxt, &fk, 3, fn_len))
            {
                if let Some((nw, _)) = ws.get(i + 1) {
                    out.push(("name-fuzzy".to_string(), format!("{} {}", w, nw)));
                    matched_full = true;
                    break;
                }
            }
        }
        if !matched_full && !is_guessed {
            for (i, (w, k)) in ws.iter().enumerate() {
                if lk.chars().count().max(ln_len) >= 5 && close(k, &lk, 4, ln_len) {
                    let prev = if i > 0 { ws[i - 1].0.as_str() } else { "" };
                    let mut chars = prev.chars();
                    let first_upper = chars.next().is_some_and(|c| c.is_uppercase());
                    let rest_str: String = chars.collect();
                    let rest_lower = !rest_str.is_empty()
                        && rest_str.chars().all(|c| c.is_lowercase());
                    if first_upper
                        && rest_lower
                        && prev.chars().count() >= 3
                        && !close(&key(prev), &fk, 3, fn_len)
                    {
                        continue;
                    }
                    out.push(("surname-fuzzy".to_string(), w.clone()));
                    break;
                }
                if first_alone && fk.chars().count().max(fn_len) >= 6 && close(k, &fk, 3, fn_len) {
                    out.push(("first-fuzzy".to_string(), w.clone()));
                    break;
                }
            }
        }
    }

    let mine: HashSet<String> = emails
        .iter()
        .filter(|e| e.contains('@'))
        .map(|e| email_key(e, true))
        .collect();
    let plain: HashSet<String> = emails
        .iter()
        .filter(|e| e.contains('@'))
        .map(|e| email_key(e, false))
        .collect();
    if !mine.is_empty() {
        let cleaned_text = clean(text);
        for found in find_emails(&cleaned_text) {
            let fk_ = email_key(&found, true);
            if mine.contains(&fk_) {
                if !text.contains(&found) || !plain.contains(&email_key(&found, false)) {
                    out.push(("email-fuzzy".to_string(), found));
                }
                continue;
            }
            if let Some((fl, fd)) = fk_.split_once('@') {
                for m in &mine {
                    if let Some((ml, md)) = m.split_once('@') {
                        let b = budget(ml.chars().count());
                        if (fl == ml && osa(fd, md, 1) <= 1)
                            || (fd == md && osa(fl, ml, b) <= b)
                        {
                            out.push(("email-fuzzy".to_string(), found.clone()));
                            break;
                        }
                    }
                }
            }
        }
    }
    out
}

fn placeholder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)@(?:[\w-]+\.)*(?:example\.(?:com|org|net)|example|invalid|test|localhost)$|^(?:no-?reply|do-?not-?reply)@|@users\.noreply\.github\.com$",
        )
        .unwrap()
    })
}

fn field_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:(^|\s)(?:-A|--user-agent)(?:\s+|=)?(?:"([^"]*)"|'([^']*)'|(\S+)))|(?:\b(?:user[-_]agent|from|x-contact|x-email|contact)["']?\s*[:=]\s*(?:"([^"]*)"|'([^']*)'|([^"'\n}]+)))|(?:\buser\.email\s*=\s*(?:"([^"]*)"|'([^']*)'|(\S+)))|(?:[?&](?:e-?mail|mail|contact|from)=([^&\s"']+))"#,
        )
        .unwrap()
    })
}

pub fn contact_hits(text: &str, alias: &[String]) -> Vec<(String, String)> {
    if !text.contains('@') && !text.contains("%40") && !text.contains("%2540") {
        // Fast check: wait, look-alike or encoded '@' might still exist, but '@' or '%' is required
        if !text.contains('%') && text.is_ascii() {
            return Vec::new();
        }
    }
    let allowed: HashSet<String> = alias
        .iter()
        .filter(|a| a.contains('@'))
        .map(|a| a.trim().to_lowercase())
        .collect();
    let mut out = Vec::new();
    for cap in field_re().captures_iter(text) {
        let val_raw = (2..=11)
            .find_map(|idx| cap.get(idx).map(|m| m.as_str()))
            .unwrap_or("");
        let val = url_unquote(val_raw);
        let raw: HashSet<String> = find_emails(&val)
            .into_iter()
            .map(|e| e.to_lowercase())
            .collect();
        for e in find_emails(&clean(&val)) {
            let low = e.to_lowercase();
            if (allowed.contains(&low) && raw.contains(&low)) || placeholder_re().is_match(&e) {
                continue;
            }
            out.push(("contact-email".to_string(), e));
        }
    }
    out
}
