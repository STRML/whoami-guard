use serde_json::{json, Map, Value};
use std::fs;
use std::path::Path;

use crate::allow;
use crate::hook;
use crate::util::{py_json_dumps_sorted, random_hex, sha256_hex, unix_now};

pub const FILE: &str = "control-once.json";
pub const TTL: f64 = 600.0;

pub fn digest(event: &Value) -> String {
    let tool_name = event.get("tool_name").cloned().unwrap_or(Value::Null);
    let tool_input = event.get("tool_input").cloned().unwrap_or(Value::Null);
    let cwd = event.get("cwd").cloned().unwrap_or(Value::Null);
    let payload = Value::Array(vec![tool_name, tool_input, cwd]);
    sha256_hex(py_json_dumps_sorted(&payload).as_bytes())
}

fn read_map(home: &Path) -> Map<String, Value> {
    match fs::read_to_string(home.join(FILE)) {
        Ok(text) => match serde_json::from_str::<Value>(&text) {
            Ok(Value::Object(m)) => m,
            _ => Map::new(),
        },
        Err(_) => Map::new(),
    }
}

fn write_map(home: &Path, map: &Map<String, Value>) -> Result<(), std::io::Error> {
    fs::create_dir_all(home)?;
    let tmp = home.join(format!("{}.{}.tmp", FILE, random_hex(8)));
    let payload = serde_json::to_string(&Value::Object(map.clone()))
        .unwrap_or_else(|_| "{}".to_string());
    let res = fs::write(&tmp, payload).and_then(|_| fs::rename(&tmp, home.join(FILE)));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub fn grant(home: &Path, sid: &str, key: &str, epoch: &str) -> Result<(), String> {
    if key.len() != 64 || !key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("--control-once requires the exact 64-character digest from the block message".to_string());
    }
    let mut data = read_map(home);
    data.insert(
        sid.to_string(),
        json!({
            "digest": key,
            "until": unix_now() + TTL,
            "epoch": epoch,
        }),
    );
    write_map(home, &data).map_err(|e| e.to_string())
}

pub fn consume(event: &Value, home: &Path) -> bool {
    let sid = hook::event_session_id(event);
    if sid.is_empty() || !home.join(FILE).exists() {
        return false;
    }
    let lock = match allow::acquire_lock(home) {
        Some(l) => l,
        None => return false,
    };
    let result = (|| {
        let mut data = read_map(home);
        let rec = match data.get(&sid) {
            Some(Value::Object(m)) => m,
            _ => return false,
        };
        let epoch = hook::epoch_for(home);
        if epoch == hook::EPOCH_BROKEN {
            return false;
        }
        let rec_digest = rec.get("digest").and_then(|v| v.as_str()).unwrap_or("");
        let rec_epoch = rec.get("epoch").and_then(|v| v.as_str()).unwrap_or("");
        let until = hook::num_val(rec.get("until"));
        let now = unix_now();
        if rec_digest != digest(event) || rec_epoch != epoch || !(now < until && until <= now + TTL) {
            return false;
        }
        data.remove(&sid);
        write_map(home, &data).is_ok()
    })();
    let _ = fs::remove_file(lock);
    result
}
