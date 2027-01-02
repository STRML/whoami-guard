use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::util::{fnmatchcase, home_dir};

const GLOB_CHARS: &[char] = &['*', '?', '[', ']'];

pub fn ssh_aliases() -> Vec<String> {
    let path = home_dir().join(".ssh").join("config");
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut blocks: Vec<(Vec<String>, String)> = Vec::new();
    let mut cur_hosts: Vec<String> = Vec::new();
    let mut cur_target = String::new();

    for line in text.lines() {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if let Some(rest) = strip_ssh_directive(trimmed, "host") {
            if !cur_hosts.is_empty() {
                blocks.push((std::mem::take(&mut cur_hosts), std::mem::take(&mut cur_target)));
            }
            let body = rest.split('#').next().unwrap_or("");
            cur_hosts = body
                .split_whitespace()
                .filter(|n| !n.starts_with('!') && !n.chars().any(|c| GLOB_CHARS.contains(&c)))
                .map(|s| s.to_string())
                .collect();
            cur_target.clear();
        } else if is_match_line(trimmed) {
            if !cur_hosts.is_empty() {
                blocks.push((std::mem::take(&mut cur_hosts), std::mem::take(&mut cur_target)));
            }
            cur_hosts.clear();
            cur_target.clear();
        } else if !cur_hosts.is_empty() && cur_target.is_empty() {
            if let Some(rest) = strip_ssh_directive(trimmed, "hostname") {
                let body = rest.split('#').next().unwrap_or("");
                if let Some(first) = body.split_whitespace().next() {
                    cur_target = first.to_string();
                }
            }
        }
    }
    if !cur_hosts.is_empty() {
        blocks.push((cur_hosts, cur_target));
    }

    let mut out = Vec::new();
    for (names, target) in blocks {
        for n in names {
            let own = if !target.is_empty() {
                is_own(&target, &[], true)
            } else {
                is_own(&n, &[], true)
            };
            if own && !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

fn strip_ssh_directive<'a>(trimmed: &'a str, kw: &str) -> Option<&'a str> {
    if trimmed.len() <= kw.len() {
        return None;
    }
    let (head, tail) = trimmed.split_at(kw.len());
    if !head.eq_ignore_ascii_case(kw) {
        return None;
    }
    let first = tail.as_bytes()[0];
    if matches!(first, b' ' | b'\t' | b'=') {
        Some(tail.trim_start_matches([' ', '\t', '=']))
    } else {
        None
    }
}

fn is_match_line(trimmed: &str) -> bool {
    if trimmed.len() < 5 {
        return false;
    }
    let (head, tail) = trimmed.split_at(5);
    if !head.eq_ignore_ascii_case("match") {
        return false;
    }
    tail.is_empty() || !tail.as_bytes()[0].is_ascii_alphanumeric() && tail.as_bytes()[0] != b'_'
}

fn is_builtin_own_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || o[0] == 127
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10
        }
    }
}

fn ip_in_cidr(ip: IpAddr, pattern: &str) -> Option<bool> {
    let (addr_str, prefix_str) = pattern.split_once('/')?;
    let prefix: u32 = prefix_str.parse().ok()?;
    let net_ip: IpAddr = addr_str.parse().ok()?;
    match (ip, net_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
            Some((u32::from(a) & mask) == (u32::from(b) & mask))
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 { 0u128 } else { !0u128 << (128 - prefix) };
            Some((u128::from(a) & mask) == (u128::from(b) & mask))
        }
        _ => Some(false),
    }
}

fn matches_pattern(host: &str, ip: Option<IpAddr>, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if let Some(ip_val) = ip {
        if pat.contains('/') {
            return ip_in_cidr(ip_val, &pat).unwrap_or(false);
        }
    }
    fnmatchcase(host, &pat)
}

pub fn parse_ip(s: &str) -> Option<IpAddr> {
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        return Some(IpAddr::V4(v4));
    }
    if let Ok(v6) = s.parse::<Ipv6Addr>() {
        return Some(IpAddr::V6(v6));
    }
    None
}

pub fn is_own(host: &str, extra: &[String], include_builtin: bool) -> bool {
    let mut raw = host.trim().to_ascii_lowercase();
    if raw.starts_with('[') && raw.ends_with(']') && raw.len() >= 2 {
        raw = raw[1..raw.len() - 1].to_string();
    }
    let ip = if let Some((addr, _)) = raw.split_once('%') {
        match parse_ip(addr) {
            Some(IpAddr::V6(v6)) => {
                raw = addr.to_string();
                Some(IpAddr::V6(v6))
            }
            _ => return false,
        }
    } else {
        while raw.ends_with('.') {
            raw.pop();
        }
        parse_ip(&raw)
    };
    if raw.is_empty() {
        return false;
    }
    if include_builtin {
        if let Some(ip_val) = ip {
            if is_builtin_own_ip(ip_val) {
                return true;
            }
        }
        if raw == "localhost" || raw.ends_with(".local") || raw.ends_with(".ts.net") {
            return true;
        }
    }
    extra.iter().any(|p| matches_pattern(&raw, ip, p))
}
