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
           created INTEGER NOT NULL);
         -- M2: collection + encrypted backup + drift
         CREATE TABLE IF NOT EXISTS settings(
           key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS backup_blobs(
           hash TEXT PRIMARY KEY, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL,
           size INTEGER NOT NULL, created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS backups(
           id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL,
           blob_hash TEXT NOT NULL, version INTEGER NOT NULL,
           command TEXT NOT NULL, collected_by TEXT NOT NULL,
           normalized_hash TEXT NOT NULL DEFAULT '',
           masked_regions INTEGER NOT NULL DEFAULT 0,
           pinned INTEGER NOT NULL DEFAULT 0,
           created INTEGER NOT NULL, UNIQUE(device_id, version));
         CREATE TABLE IF NOT EXISTS collections(
           id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL,
           actor TEXT NOT NULL, trigger TEXT NOT NULL, command TEXT NOT NULL,
           status TEXT NOT NULL, error_kind TEXT NOT NULL DEFAULT '',
           error TEXT NOT NULL DEFAULT '', backup_id INTEGER,
           started INTEGER NOT NULL, finished INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS drift_results(
           id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL,
           backup_id INTEGER, render_id INTEGER, template_id INTEGER,
           state TEXT NOT NULL, reason TEXT NOT NULL,
           masked_regions INTEGER NOT NULL DEFAULT 0,
           added INTEGER NOT NULL DEFAULT 0, removed INTEGER NOT NULL DEFAULT 0,
           detail_json TEXT NOT NULL DEFAULT '{}',
           computed_by TEXT NOT NULL, computed INTEGER NOT NULL);
         CREATE VIRTUAL TABLE IF NOT EXISTS config_search USING fts5(
           device_name, backup_id UNINDEXED, redacted_text);
         -- M3: compliance rules + waivers + advisory remediation plans
         CREATE TABLE IF NOT EXISTS compliance_rules(
           id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
           description TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'medium',
           rule_type TEXT NOT NULL, pattern TEXT NOT NULL DEFAULT '',
           section TEXT NOT NULL DEFAULT '', value_key TEXT NOT NULL DEFAULT '',
           expected_value TEXT NOT NULL DEFAULT '',
           presence_only INTEGER NOT NULL DEFAULT 0,
           selector_json TEXT NOT NULL DEFAULT '{}',
           enabled INTEGER NOT NULL DEFAULT 1, builtin INTEGER NOT NULL DEFAULT 0,
           version INTEGER NOT NULL DEFAULT 1,
           created_by TEXT NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS compliance_rule_versions(
           id INTEGER PRIMARY KEY, rule_id INTEGER NOT NULL, version INTEGER NOT NULL,
           definition_json TEXT NOT NULL, created_by TEXT NOT NULL, created INTEGER NOT NULL,
           UNIQUE(rule_id, version));
         CREATE TABLE IF NOT EXISTS compliance_runs(
           id INTEGER PRIMARY KEY, trigger TEXT NOT NULL, actor TEXT NOT NULL,
           device_id INTEGER, rules_evaluated INTEGER NOT NULL DEFAULT 0,
           results_count INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS compliance_results(
           id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL,
           rule_id INTEGER NOT NULL, rule_version INTEGER NOT NULL,
           device_id INTEGER NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL,
           evidence_json TEXT NOT NULL DEFAULT '{}',
           backup_id INTEGER, backup_hash TEXT,
           evaluated INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS compliance_waivers(
           id INTEGER PRIMARY KEY, rule_id INTEGER NOT NULL,
           device_id INTEGER, selector_json TEXT NOT NULL DEFAULT '{}',
           reason TEXT NOT NULL, owner TEXT NOT NULL,
           expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
           created_by TEXT NOT NULL, created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS remediation_plans(
           id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL,
           version INTEGER NOT NULL, hash TEXT NOT NULL,
           advisory INTEGER NOT NULL DEFAULT 1, executable INTEGER NOT NULL DEFAULT 0,
           inputs_json TEXT NOT NULL DEFAULT '{}',
           items_json TEXT NOT NULL DEFAULT '[]',
           diff_text TEXT NOT NULL DEFAULT '',
           created_by TEXT NOT NULL, created INTEGER NOT NULL,
           UNIQUE(device_id, version));
         -- M4: push plans via RunForge (hash-pinned, encrypted artifacts)
         CREATE TABLE IF NOT EXISTS push_plans(
           id INTEGER PRIMARY KEY, name TEXT NOT NULL,
           source_type TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'push',
           state TEXT NOT NULL DEFAULT 'draft', plan_hash TEXT NOT NULL DEFAULT '',
           wave_size INTEGER NOT NULL DEFAULT 1,
           abort_threshold_count INTEGER NOT NULL DEFAULT 0,
           abort_threshold_percent INTEGER NOT NULL DEFAULT 0,
           auto_rollback INTEGER NOT NULL DEFAULT 0,
           parent_plan_id INTEGER,
           simulation_json TEXT NOT NULL DEFAULT '{}',
           created_by TEXT NOT NULL, approved_by TEXT NOT NULL DEFAULT '',
           approval_id TEXT NOT NULL DEFAULT '', approved_at INTEGER,
           simulated_ack INTEGER NOT NULL DEFAULT 0,
           expires_at INTEGER NOT NULL, created INTEGER NOT NULL,
           updated INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS push_artifacts(
           id INTEGER PRIMARY KEY, plan_id INTEGER NOT NULL,
           device_id INTEGER NOT NULL, kind TEXT NOT NULL,
           hash TEXT NOT NULL, size INTEGER NOT NULL,
           nonce BLOB NOT NULL, ciphertext BLOB NOT NULL,
           wrapped_dek_nonce BLOB NOT NULL, wrapped_dek BLOB NOT NULL,
           secret_material INTEGER NOT NULL DEFAULT 0,
           expires_at INTEGER NOT NULL, shredded INTEGER NOT NULL DEFAULT 0,
           created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS push_plan_targets(
           id INTEGER PRIMARY KEY, plan_id INTEGER NOT NULL,
           device_id INTEGER NOT NULL, wave INTEGER NOT NULL DEFAULT 1,
           state TEXT NOT NULL DEFAULT 'pending',
           artifact_id INTEGER, manifest_json TEXT NOT NULL DEFAULT '{}',
           manifest_hash TEXT NOT NULL DEFAULT '',
           pre_backup_id INTEGER, pre_backup_hash TEXT NOT NULL DEFAULT '',
           intended_hash TEXT NOT NULL DEFAULT '',
           runforge_execution_id TEXT NOT NULL DEFAULT '',
           post_backup_id INTEGER, post_check_state TEXT NOT NULL DEFAULT '',
           error TEXT NOT NULL DEFAULT '',
           created INTEGER NOT NULL, updated INTEGER NOT NULL,
           UNIQUE(plan_id, device_id));
         CREATE TABLE IF NOT EXISTS push_events(
           id INTEGER PRIMARY KEY, plan_id INTEGER NOT NULL,
           device_id INTEGER, event TEXT NOT NULL, actor TEXT NOT NULL,
           detail_json TEXT NOT NULL DEFAULT '{}', created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS executions(
           id INTEGER PRIMARY KEY, plan_id INTEGER NOT NULL,
           device_id INTEGER NOT NULL, wave INTEGER NOT NULL DEFAULT 1,
           runforge_execution_id TEXT NOT NULL DEFAULT '',
           state TEXT NOT NULL, actor TEXT NOT NULL,
           detail_json TEXT NOT NULL DEFAULT '{}',
           started INTEGER NOT NULL, finished INTEGER);
         -- ForgeWitness adapter: pack pin + verdicts + evidence refs
         -- only. Raw evidence is never cached here; service token is
         -- env-reference only and never stored in this table.
         CREATE TABLE IF NOT EXISTS push_plan_witness(
           plan_id INTEGER PRIMARY KEY,
           state TEXT NOT NULL DEFAULT 'attached',
           pack_id TEXT NOT NULL DEFAULT '', pack_version INTEGER,
           pack_hash TEXT NOT NULL DEFAULT '',
           intent_json TEXT NOT NULL DEFAULT '{}',
           intent_hash TEXT NOT NULL DEFAULT '',
           device_map_json TEXT NOT NULL DEFAULT '{}',
           pre_run_id TEXT NOT NULL DEFAULT '',
           pre_runs_json TEXT NOT NULL DEFAULT '[]',
           pre_verdict TEXT NOT NULL DEFAULT '',
           pre_checked_at INTEGER,
           freshness_ttl_secs INTEGER NOT NULL DEFAULT 3600,
           pre_evidence_ref_json TEXT NOT NULL DEFAULT '{}',
           post_run_id TEXT NOT NULL DEFAULT '',
           post_runs_json TEXT NOT NULL DEFAULT '[]',
           post_verdict TEXT NOT NULL DEFAULT '',
           post_checked_at INTEGER,
           post_evidence_ref_json TEXT NOT NULL DEFAULT '{}',
           warning_ack_json TEXT NOT NULL DEFAULT '{}',
           gate_label TEXT NOT NULL DEFAULT 'forgewitness-attached',
           attached_by TEXT NOT NULL DEFAULT '', attached_at INTEGER,
           detached_by TEXT NOT NULL DEFAULT '', detached_at INTEGER,
           detach_reason TEXT NOT NULL DEFAULT '',
           updated INTEGER NOT NULL DEFAULT 0);
         -- M5: Day-0 ZTP enrollment (default-off, token hashed only)
         CREATE TABLE IF NOT EXISTS ztp_enrollments(
           id INTEGER PRIMARY KEY, serial TEXT UNIQUE NOT NULL,
           mac TEXT NOT NULL DEFAULT '',
           device_id INTEGER, device_name TEXT NOT NULL DEFAULT '',
           site TEXT NOT NULL DEFAULT '', country TEXT NOT NULL DEFAULT '',
           role TEXT NOT NULL DEFAULT '', vendor TEXT NOT NULL DEFAULT '',
           os_family TEXT NOT NULL DEFAULT '',
           template_id INTEGER, template_version INTEGER,
           selector_json TEXT NOT NULL DEFAULT '{}',
           bootstrap_cred_ref TEXT NOT NULL DEFAULT '',
           state TEXT NOT NULL DEFAULT 'expected',
           allowlisted INTEGER NOT NULL DEFAULT 1,
           config_hash TEXT NOT NULL DEFAULT '',
           config_redacted TEXT NOT NULL DEFAULT '',
           secret_refs_json TEXT NOT NULL DEFAULT '[]',
           claim_receipt_hash TEXT NOT NULL DEFAULT '',
           token_hash TEXT NOT NULL DEFAULT '',
           token_issued_at INTEGER, token_expires_at INTEGER,
           token_used_at INTEGER,
           callback_token_hash TEXT NOT NULL DEFAULT '',
           callback_expires_at INTEGER, callback_used_at INTEGER,
           claimed_at INTEGER, confirmed_by TEXT NOT NULL DEFAULT '',
           confirmed_at INTEGER, delivered_at INTEGER, enrolled_at INTEGER,
           rotation_state TEXT NOT NULL DEFAULT '',
           reject_reason TEXT NOT NULL DEFAULT '',
           created_by TEXT NOT NULL, created INTEGER NOT NULL,
           updated INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS ztp_attempts(
           id INTEGER PRIMARY KEY, enrollment_id INTEGER,
           serial TEXT NOT NULL DEFAULT '', mac TEXT NOT NULL DEFAULT '',
           source_ip TEXT NOT NULL DEFAULT '', action TEXT NOT NULL,
           result TEXT NOT NULL, alert INTEGER NOT NULL DEFAULT 0,
           detail TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL);",
    )
    .expect("init schema");
    // M2 device columns (migration for M1 databases; collection default-OFF)
    let existing: Vec<String> = {
        let mut stmt = conn.prepare("PRAGMA table_info(devices)").unwrap();
        stmt.query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect()
    };
    for (col, ddl) in [
        ("ssh_host", "TEXT NOT NULL DEFAULT ''"),
        ("ssh_port", "INTEGER NOT NULL DEFAULT 22"),
        ("ssh_username", "TEXT NOT NULL DEFAULT ''"),
        ("credential_ref", "TEXT NOT NULL DEFAULT ''"),
        ("collection_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("collection_interval_secs", "INTEGER NOT NULL DEFAULT 0"),
        ("collection_timeout_secs", "INTEGER NOT NULL DEFAULT 30"),
        ("host_key_policy", "TEXT NOT NULL DEFAULT 'tofu'"),
        ("host_key_fingerprint", "TEXT NOT NULL DEFAULT ''"),
        ("last_collection_at", "INTEGER"),
        ("last_collection_status", "TEXT NOT NULL DEFAULT 'never'"),
        ("last_collection_error", "TEXT NOT NULL DEFAULT ''"),
        ("next_collection_at", "INTEGER"),
    ] {
        if !existing.iter().any(|c| c == col) {
            conn.execute(&format!("ALTER TABLE devices ADD COLUMN {col} {ddl}"), [])
                .expect("migrate devices");
        }
    }
    Db(Mutex::new(conn))
}

pub fn audit(conn: &Connection, actor: &str, action: &str, target: &str, detail: &Value) {
    let _ = conn.execute(
        "INSERT INTO audit(actor,action,target,detail_json,created) VALUES(?1,?2,?3,?4,?5)",
        rusqlite::params![actor, action, target, detail.to_string(), now()],
    );
}

pub fn get_setting(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row(
        "SELECT value FROM settings WHERE key=?1",
        rusqlite::params![key],
        |r| r.get(0),
    )
    .ok()
}

pub fn set_setting(conn: &Connection, key: &str, value: &str) {
    let _ = conn.execute(
        "INSERT INTO settings(key,value) VALUES(?1,?2)
         ON CONFLICT(key) DO UPDATE SET value=?2",
        rusqlite::params![key, value],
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
