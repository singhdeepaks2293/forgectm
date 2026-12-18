//! SQLite store. WAL + busy_timeout + short single-writer transactions
//! (family contract). One server process per data dir.

use rusqlite::Connection;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Mutex;

pub struct Db(pub Mutex<Connection>);

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn open(data_dir: &Path) -> Db {
    std::fs::create_dir_all(data_dir).expect("create data dir");
    let conn = Connection::open(data_dir.join("forgectm.db")).expect("open sqlite");
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS users(
           id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
           password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'operator',
           must_change INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS sessions(
           token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
           expires INTEGER NOT NULL, created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS api_tokens(
           id INTEGER PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
           user_id INTEGER NOT NULL, created INTEGER NOT NULL, last_used INTEGER);
         CREATE TABLE IF NOT EXISTS templates(
           id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, vendor TEXT NOT NULL DEFAULT '',
           os_family TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
           selector_json TEXT NOT NULL DEFAULT '{}', features_json TEXT NOT NULL DEFAULT '[]',
           created_by TEXT NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS template_versions(
           id INTEGER PRIMARY KEY, template_id INTEGER NOT NULL, version INTEGER NOT NULL,
           body TEXT NOT NULL, body_hash TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
           created_by TEXT NOT NULL, created INTEGER NOT NULL,
           UNIQUE(template_id, version));
         CREATE TABLE IF NOT EXISTS variable_layers(
           id INTEGER PRIMARY KEY, scope_type TEXT NOT NULL, scope_key TEXT NOT NULL,
           vars_json TEXT NOT NULL, updated_by TEXT NOT NULL, updated INTEGER NOT NULL,
           UNIQUE(scope_type, scope_key));
         CREATE TABLE IF NOT EXISTS devices(
           id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, site TEXT NOT NULL DEFAULT '',
           country TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT '',
           tags_json TEXT NOT NULL DEFAULT '[]', vendor TEXT NOT NULL DEFAULT '',
           os_family TEXT NOT NULL DEFAULT '', mgmt_ip TEXT NOT NULL DEFAULT '',
           vars_json TEXT NOT NULL DEFAULT '{}', source TEXT NOT NULL DEFAULT 'standalone',
           created INTEGER NOT NULL, updated INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS baselines(
           id INTEGER PRIMARY KEY, device_id INTEGER, name TEXT NOT NULL,
           text_redacted TEXT NOT NULL, original_hash TEXT NOT NULL,
           created_by TEXT NOT NULL, created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS renders(
           id INTEGER PRIMARY KEY, template_id INTEGER NOT NULL, template_version INTEGER NOT NULL,
           device_id INTEGER, device_name TEXT NOT NULL DEFAULT '',
           redacted_text TEXT NOT NULL, hash TEXT NOT NULL,
           secret_refs_json TEXT NOT NULL DEFAULT '[]',
           variable_snapshot_json TEXT NOT NULL DEFAULT '{}',
           validation_json TEXT NOT NULL DEFAULT '{}',
           created_by TEXT NOT NULL, created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS audit(
           id INTEGER PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
           target TEXT NOT NULL, detail_json TEXT NOT NULL DEFAULT '{}',
           created INTEGER NOT NULL);",
    )
    .expect("init schema");
    Db(Mutex::new(conn))
}

pub fn audit(conn: &Connection, actor: &str, action: &str, target: &str, detail: &Value) {
    let _ = conn.execute(
        "INSERT INTO audit(actor,action,target,detail_json,created) VALUES(?1,?2,?3,?4,?5)",
        rusqlite::params![actor, action, target, detail.to_string(), now()],
    );
}

pub fn rows_to_json(conn: &Connection, sql: &str, params: &[&dyn rusqlite::ToSql]) -> Vec<Value> {
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(_) => return vec![],
    };
    let cols: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
    let mapped = stmt.query_map(params, |row| {
        let mut obj = serde_json::Map::new();
        for (i, c) in cols.iter().enumerate() {
            let v = row.get_ref(i)?;
            let val = match v {
                rusqlite::types::ValueRef::Null => Value::Null,
                rusqlite::types::ValueRef::Integer(n) => json!(n),
                rusqlite::types::ValueRef::Real(f) => json!(f),
                rusqlite::types::ValueRef::Text(t) => {
                    let s = String::from_utf8_lossy(t).to_string();
                    if c.ends_with("_json") {
                        serde_json::from_str(&s).unwrap_or(Value::String(s))
                    } else {
                        Value::String(s)
                    }
                }
                rusqlite::types::ValueRef::Blob(b) => json!(hex::encode(b)),
            };
            // strip _json suffix in API output
            let key = c.strip_suffix("_json").unwrap_or(c).to_string();
            obj.insert(key, val);
        }
        Ok(Value::Object(obj))
    });
    match mapped {
        Ok(it) => it.filter_map(|r| r.ok()).collect(),
        Err(_) => vec![],
    }
}
