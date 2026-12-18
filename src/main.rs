//! ForgeCTM M1 — templates + render preview + diff. No device contact.
//! Modes: serve (GUI+API) / serve --no-ui (API only) / admin create-user / version.
//! Auth on every API route; loopback bind by default; API-first.

use axum::{
    extract::{Path as AxPath, Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Extension, Json, Router,
};
use forgectm::capability;
use forgectm::collect;
use forgectm::crypto;
use forgectm::db::{self, Db};
use forgectm::normalize;
use forgectm::render;
use forgectm::ui;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone)]
struct AppState {
    db: Arc<Db>,
    ui_enabled: bool,
    /// Err = backup key missing/wrong: collection+backup fail loudly,
    /// M1 features keep working.
    backup_key: Result<Arc<crypto::BackupKey>, String>,
    in_flight: Arc<std::sync::Mutex<HashSet<i64>>>,
}

/// Resolve backup key from env; verify against stored key-check so a
/// wrong key is detected at startup, not at first restore.
fn init_backup_key(db: &Db) -> Result<Arc<crypto::BackupKey>, String> {
    let conn = db.0.lock().unwrap();
    let key = if let Ok(hexkey) = std::env::var("FORGECTM_BACKUP_KEY") {
        if hexkey.trim().is_empty() {
            return Err("FORGECTM_BACKUP_KEY is set but empty".into());
        }
        crypto::BackupKey::from_hex(&hexkey)?
    } else if let Ok(pass) = std::env::var("FORGECTM_BACKUP_PASSPHRASE") {
        if pass.is_empty() {
            return Err("FORGECTM_BACKUP_PASSPHRASE is set but empty".into());
        }
        let salt = match db::get_setting(&conn, "backup_salt") {
            Some(hexsalt) => hex::decode(&hexsalt).unwrap_or_else(|_| crypto::random_salt()),
            None => {
                let salt = crypto::random_salt();
                db::set_setting(&conn, "backup_salt", &hex::encode(&salt));
                salt
            }
        };
        crypto::BackupKey::derive_passphrase(&pass, &salt)?
    } else {
        return Err(
            "backup key not configured: set FORGECTM_BACKUP_KEY (64 hex chars) or              FORGECTM_BACKUP_PASSPHRASE (>=12 chars). Collection/backup are disabled              until then; losing the key makes backups unrecoverable"
                .into(),
        );
    };
    match db::get_setting(&conn, "backup_key_check") {
        Some(stored) => {
            let parts: Vec<&str> = stored.split(':').collect();
            let ok = parts.len() == 2
                && hex::decode(parts[0])
                    .ok()
                    .zip(hex::decode(parts[1]).ok())
                    .map(|(n, c)| key.verify_key_check(&n, &c))
                    .unwrap_or(false);
            if !ok {
                return Err(
                    "WRONG backup key/passphrase for this data dir (key-check mismatch);                      collection/backup refused. Restore the original key — backups                      cannot be decrypted with a different one"
                        .into(),
                );
            }
        }
        None => {
            let (nonce, ct) = key.make_key_check();
            db::set_setting(
                &conn,
                "backup_key_check",
                &format!("{}:{}", hex::encode(nonce), hex::encode(ct)),
            );
        }
    }
    Ok(Arc::new(key))
}

#[derive(Clone)]
struct Actor {
    user_id: i64,
    username: String,
    role: String,
    via: String, // session | api_token
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
fn has(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn hash_password(pw: &str) -> String {
    use argon2::{
        password_hash::{PasswordHasher, SaltString},
        Argon2,
    };
    use rand::rngs::OsRng;
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .unwrap()
        .to_string()
}
fn verify_password(pw: &str, hash: &str) -> bool {
    use argon2::{
        password_hash::{PasswordHash, PasswordVerifier},
        Argon2,
    };
    PasswordHash::new(hash)
        .map(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
        .unwrap_or(false)
}
fn random_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    format!("fctm_{}", hex::encode(b))
}
fn token_hash(t: &str) -> String {
    render::sha256_hex(t)
}

fn bootstrap(state: &AppState) {
    let conn = state.db.0.lock().unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
        .unwrap_or(0);
    if count > 0 {
        return;
    }
    let username = std::env::var("FORGECTM_ADMIN_USER").unwrap_or_else(|_| "admin".into());
    let (password, must_change) = match std::env::var("FORGECTM_ADMIN_PASSWORD") {
        Ok(p) if !p.is_empty() => (p, 0),
        _ => ("admin".to_string(), 1),
    };
    let _ = conn.execute(
        "INSERT INTO users(username,password_hash,role,must_change,created) VALUES(?1,?2,'admin',?3,?4)",
        rusqlite::params![username, hash_password(&password), must_change, db::now()]);
    if must_change == 1 {
        eprintln!("[forgectm] WARNING: default admin created ({username}/admin). Change the password immediately or set FORGECTM_ADMIN_PASSWORD.");
    } else {
        eprintln!("[forgectm] admin user '{username}' created from environment");
    }
    db::audit(
        &conn,
        "bootstrap",
        "user.create",
        &format!("user:{username}"),
        &json!({"role":"admin"}),
    );
}

fn authenticate(state: &AppState, req: &Request) -> Option<Actor> {
    let auth = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = auth.strip_prefix("Bearer ")?;
    let th = token_hash(token);
    let conn = state.db.0.lock().unwrap();
    if let Ok((uid, username, role)) = conn.query_row(
        "SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id
         WHERE s.token_hash=?1 AND s.expires>?2",
        rusqlite::params![th, db::now()],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        },
    ) {
        return Some(Actor {
            user_id: uid,
            username,
            role,
            via: "session".into(),
        });
    }
    if let Ok((tid, uid, username, role)) = conn.query_row(
        "SELECT t.id,u.id,u.username,u.role FROM api_tokens t JOIN users u ON u.id=t.user_id
         WHERE t.token_hash=?1",
        rusqlite::params![th],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        },
    ) {
        let _ = conn.execute(
            "UPDATE api_tokens SET last_used=?1 WHERE id=?2",
            rusqlite::params![db::now(), tid],
        );
        return Some(Actor {
            user_id: uid,
            username,
            role,
            via: "api_token".into(),
        });
    }
    None
}

async fn auth_mw(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    // login is the only unauthenticated API route; everything else 401.
    if req.uri().path() == "/api/auth/login" {
        return next.run(req).await;
    }
    match authenticate(&state, &req) {
        Some(actor) => {
            // viewer role is read-only
            if actor.role == "viewer" && req.method() != axum::http::Method::GET {
                return err(StatusCode::FORBIDDEN, "viewer role is read-only");
            }
            req.extensions_mut().insert(actor);
            next.run(req).await
        }
        None => err(StatusCode::UNAUTHORIZED,
                    "authentication required (open != unauthenticated); POST /api/auth/login or use an API token"),
    }
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error": msg}))).into_response()
}
fn err_issues(issues: Vec<Value>) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({"error": "validation failed loudly", "issues": issues})),
    )
        .into_response()
}
fn require_admin(a: &Actor) -> Result<Actor, Response> {
    let a = a.clone();
    if a.role != "admin" {
        return Err(err(StatusCode::FORBIDDEN, "admin role required"));
    }
    Ok(a)
}
fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}

// ---------- auth / users / tokens ----------

async fn login(State(st): State<AppState>, Json(body): Json<Value>) -> Response {
    let (username, password) = (s(&body, "username"), s(&body, "password"));
    let conn = st.db.0.lock().unwrap();
    let row = conn.query_row(
        "SELECT id,password_hash,role,must_change FROM users WHERE username=?1",
        rusqlite::params![username],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        },
    );
    match row {
        Ok((uid, hash, role, must_change)) if verify_password(&password, &hash) => {
            let token = random_token();
            let _ = conn.execute(
                "INSERT INTO sessions(token_hash,user_id,expires,created) VALUES(?1,?2,?3,?4)",
                rusqlite::params![token_hash(&token), uid, db::now() + 7 * 86400, db::now()],
            );
            db::audit(
                &conn,
                &username,
                "auth.login",
                &format!("user:{username}"),
                &json!({}),
            );
            Json(json!({"token": token, "username": username, "role": role,
                        "must_change_password": must_change == 1}))
            .into_response()
        }
        _ => err(StatusCode::UNAUTHORIZED, "invalid username or password"),
    }
}

async fn me(Extension(a): Extension<Actor>) -> Response {
    Json(json!({"username": a.username, "role": a.role, "via": a.via})).into_response()
}

async fn change_password(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let (old, new) = (s(&body, "current_password"), s(&body, "new_password"));
    if new.len() < 8 {
        return err(
            StatusCode::BAD_REQUEST,
            "new password must be at least 8 characters",
        );
    }
    let conn = st.db.0.lock().unwrap();
    let hash: String = match conn.query_row(
        "SELECT password_hash FROM users WHERE id=?1",
        rusqlite::params![a.user_id],
        |r| r.get(0),
    ) {
        Ok(h) => h,
        Err(_) => return err(StatusCode::NOT_FOUND, "user not found"),
    };
    if !verify_password(&old, &hash) {
        return err(StatusCode::UNAUTHORIZED, "current password wrong");
    }
    let _ = conn.execute(
        "UPDATE users SET password_hash=?1,must_change=0 WHERE id=?2",
        rusqlite::params![hash_password(&new), a.user_id],
    );
    db::audit(
        &conn,
        &a.username,
        "user.password_change",
        &format!("user:{}", a.username),
        &json!({}),
    );
    Json(json!({"ok": true})).into_response()
}

async fn list_users(State(st): State<AppState>, Extension(a): Extension<Actor>) -> Response {
    if let Err(e) = require_admin(&a) {
        return e;
    }
    let conn = st.db.0.lock().unwrap();
    Json(json!({"users": db::rows_to_json(&conn,
        "SELECT id,username,role,must_change,created FROM users ORDER BY id", &[])}))
    .into_response()
}

async fn create_user(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let a = match require_admin(&a) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let (username, password, role) = (
        s(&body, "username"),
        s(&body, "password"),
        if s(&body, "role").is_empty() {
            "operator".into()
        } else {
            s(&body, "role")
        },
    );
    if username.is_empty() || password.len() < 8 {
        return err(
            StatusCode::BAD_REQUEST,
            "username and password (>=8 chars) required",
        );
    }
    if !["admin", "operator", "viewer"].contains(&role.as_str()) {
        return err(
            StatusCode::BAD_REQUEST,
            "role must be admin|operator|viewer",
        );
    }
    let conn = st.db.0.lock().unwrap();
    match conn.execute(
        "INSERT INTO users(username,password_hash,role,must_change,created) VALUES(?1,?2,?3,0,?4)",
        rusqlite::params![username, hash_password(&password), role, db::now()],
    ) {
        Ok(_) => {
            db::audit(
                &conn,
                &a.username,
                "user.create",
                &format!("user:{username}"),
                &json!({"role": role}),
            );
            (
                StatusCode::CREATED,
                Json(json!({"username": username, "role": role})),
            )
                .into_response()
        }
        Err(e) => err(StatusCode::CONFLICT, &format!("create user failed: {e}")),
    }
}

async fn list_tokens(State(st): State<AppState>, Extension(a): Extension<Actor>) -> Response {
    let conn = st.db.0.lock().unwrap();
    Json(json!({"tokens": db::rows_to_json(&conn,
        "SELECT id,name,created,last_used FROM api_tokens WHERE user_id=?1 ORDER BY id",
        &[&a.user_id])}))
    .into_response()
}

async fn create_token(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let name = if s(&body, "name").is_empty() {
        "token".into()
    } else {
        s(&body, "name")
    };
    let token = random_token();
    let conn = st.db.0.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO api_tokens(name,token_hash,user_id,created) VALUES(?1,?2,?3,?4)",
        rusqlite::params![name, token_hash(&token), a.user_id, db::now()],
    );
    db::audit(
        &conn,
        &a.username,
        "token.create",
        &format!("token:{name}"),
        &json!({}),
    );
    (
        StatusCode::CREATED,
        Json(json!({"name": name, "token": token,
        "note": "shown once; store it in your vault"})),
    )
        .into_response()
}

async fn delete_token(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let n = conn
        .execute(
            "DELETE FROM api_tokens WHERE id=?1 AND user_id=?2",
            rusqlite::params![id, a.user_id],
        )
        .unwrap_or(0);
    if n == 0 {
        return err(StatusCode::NOT_FOUND, "token not found");
    }
    db::audit(
        &conn,
        &a.username,
        "token.delete",
        &format!("token:{id}"),
        &json!({}),
    );
    Json(json!({"ok": true})).into_response()
}

// ---------- templates ----------

fn template_row(conn: &rusqlite::Connection, id: i64) -> Option<Value> {
    db::rows_to_json(conn,
        "SELECT t.*, (SELECT MAX(version) FROM template_versions WHERE template_id=t.id) AS latest_version
         FROM templates t WHERE t.id=?1", &[&id]).into_iter().next()
}

async fn list_templates(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    Json(json!({"templates": db::rows_to_json(&conn,
        "SELECT t.*, (SELECT MAX(version) FROM template_versions WHERE template_id=t.id) AS latest_version
         FROM templates t ORDER BY t.name", &[])})).into_response()
}

async fn create_template(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let name = s(&body, "name");
    let text = s(&body, "body");
    if name.is_empty() || text.is_empty() {
        return err(StatusCode::BAD_REQUEST, "name and body required");
    }
    let scan = render::scan_template(&text);
    if !scan.is_empty() {
        return err_issues(scan);
    }
    let conn = st.db.0.lock().unwrap();
    let now = db::now();
    if let Err(e) = conn.execute(
        "INSERT INTO templates(name,vendor,os_family,description,selector_json,features_json,created_by,created,updated)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?8)",
        rusqlite::params![name, s(&body, "vendor"), s(&body, "os_family"), s(&body, "description"),
            body.get("selector").cloned().unwrap_or(json!({})).to_string(),
            body.get("features").cloned().unwrap_or(json!([])).to_string(),
            a.username, now]) {
        return err(StatusCode::CONFLICT, &format!("create template failed: {e}"));
    }
    let id = conn.last_insert_rowid();
    let _ = conn.execute(
        "INSERT INTO template_versions(template_id,version,body,body_hash,note,created_by,created)
         VALUES(?1,1,?2,?3,?4,?5,?6)",
        rusqlite::params![
            id,
            text,
            render::sha256_hex(&text),
            s(&body, "note"),
            a.username,
            now
        ],
    );
    db::audit(
        &conn,
        &a.username,
        "template.create",
        &format!("template:{name}"),
        &json!({"version": 1}),
    );
    (StatusCode::CREATED, Json(template_row(&conn, id).unwrap())).into_response()
}

async fn get_template(State(st): State<AppState>, AxPath(id): AxPath<i64>) -> Response {
    let conn = st.db.0.lock().unwrap();
    match template_row(&conn, id) {
        Some(t) => {
            let versions = db::rows_to_json(
                &conn,
                "SELECT id,version,body_hash,note,created_by,created FROM template_versions
                 WHERE template_id=?1 ORDER BY version",
                &[&id],
            );
            Json(json!({"template": t, "versions": versions})).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "template not found"),
    }
}

async fn get_template_version(
    State(st): State<AppState>,
    AxPath((id, version)): AxPath<(i64, i64)>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    match db::rows_to_json(
        &conn,
        "SELECT * FROM template_versions WHERE template_id=?1 AND version=?2",
        &[&id, &version],
    )
    .into_iter()
    .next()
    {
        Some(v) => Json(v).into_response(),
        None => err(StatusCode::NOT_FOUND, "template version not found"),
    }
}

async fn update_template(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let Some(t) = template_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "template not found");
    };
    let now = db::now();
    let _ = conn.execute(
        "UPDATE templates SET vendor=?1,os_family=?2,description=?3,selector_json=?4,features_json=?5,updated=?6 WHERE id=?7",
        rusqlite::params![
            if body.get("vendor").is_some() { s(&body, "vendor") } else { s(&t, "vendor") },
            if body.get("os_family").is_some() { s(&body, "os_family") } else { s(&t, "os_family") },
            if body.get("description").is_some() { s(&body, "description") } else { s(&t, "description") },
            body.get("selector").cloned().unwrap_or_else(|| t["selector"].clone()).to_string(),
            body.get("features").cloned().unwrap_or_else(|| t["features"].clone()).to_string(),
            now, id]);
    let mut new_version = t["latest_version"].as_i64().unwrap_or(0);
    if let Some(text) = body["body"].as_str() {
        if text.is_empty() {
            return err(StatusCode::BAD_REQUEST, "body must not be empty");
        }
        let scan = render::scan_template(text);
        if !scan.is_empty() {
            return err_issues(scan);
        }
        new_version += 1;
        let _ = conn.execute(
            "INSERT INTO template_versions(template_id,version,body,body_hash,note,created_by,created)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            rusqlite::params![id, new_version, text, render::sha256_hex(text),
                              s(&body, "note"), a.username, now]);
    }
    db::audit(
        &conn,
        &a.username,
        "template.update",
        &format!("template:{}", s(&t, "name")),
        &json!({"version": new_version}),
    );
    Json(template_row(&conn, id).unwrap()).into_response()
}

async fn delete_template(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let Some(t) = template_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "template not found");
    };
    let _ = conn.execute(
        "DELETE FROM template_versions WHERE template_id=?1",
        rusqlite::params![id],
    );
    let _ = conn.execute("DELETE FROM templates WHERE id=?1", rusqlite::params![id]);
    db::audit(
        &conn,
        &a.username,
        "template.delete",
        &format!("template:{}", s(&t, "name")),
        &json!({}),
    );
    Json(json!({"ok": true})).into_response()
}

fn template_body(
    conn: &rusqlite::Connection,
    id: i64,
    version: Option<i64>,
) -> Option<(Value, i64, String)> {
    let t = template_row(conn, id)?;
    let v = version.unwrap_or_else(|| t["latest_version"].as_i64().unwrap_or(1));
    let body: String = conn
        .query_row(
            "SELECT body FROM template_versions WHERE template_id=?1 AND version=?2",
            rusqlite::params![id, v],
            |r| r.get(0),
        )
        .ok()?;
    Some((t, v, body))
}

async fn validate_template_ep(
    State(st): State<AppState>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let version = body["version"].as_i64();
    let Some((t, v, text)) = template_body(&conn, id, version) else {
        return err(StatusCode::NOT_FOUND, "template/version not found");
    };
    // variables: explicit vars, or merged layers for a device, or empty
    let vars = if body.get("vars").is_some() {
        body["vars"].clone()
    } else if let Some(did) = body["device_id"].as_i64() {
        match device_row(&conn, did) {
            Some(d) => render::render_context(&d, merged_vars(&conn, &d)),
            None => return err(StatusCode::NOT_FOUND, "device not found"),
        }
    } else {
        json!({})
    };
    let mut result = render::validate_template(&text, &vars);
    let features: Vec<String> = t["features"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|f| f.as_str().map(|x| x.to_string()))
        .collect();
    let cap = capability::check_features(&s(&t, "vendor"), &s(&t, "os_family"), &features);
    result["template_id"] = json!(id);
    result["template_version"] = json!(v);
    result["capability"] = cap;
    result["capability_validated"] = result["capability"]["capability_validated"].clone();
    // syntactically valid != capability validated; both reported distinctly
    result["valid"] = json!(
        result["valid"].as_bool().unwrap_or(false)
            && result["capability_validated"].as_bool().unwrap_or(false)
    );
    Json(result).into_response()
}

// ---------- devices / sites / variables ----------

fn device_row(conn: &rusqlite::Connection, id: i64) -> Option<Value> {
    db::rows_to_json(conn, "SELECT * FROM devices WHERE id=?1", &[&id])
        .into_iter()
        .next()
}

fn selector_matches(selector: &Value, device: &Value) -> bool {
    for key in ["site", "country", "role", "vendor", "os_family"] {
        if let Some(want) = selector[key].as_str() {
            if !want.is_empty() && device[key].as_str().unwrap_or("") != want {
                return false;
            }
        }
    }
    if let Some(name) = selector["device"].as_str() {
        if !name.is_empty() && device["name"].as_str().unwrap_or("") != name {
            return false;
        }
    }
    if let Some(tags) = selector["tags"].as_array() {
        let have: Vec<String> = device["tags"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|t| t.as_str().map(|x| x.to_string()))
            .collect();
        for t in tags {
            if let Some(t) = t.as_str() {
                if !have.iter().any(|h| h == t) {
                    return false;
                }
            }
        }
    }
    true
}

async fn list_devices(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    Json(json!({"devices": db::rows_to_json(&conn, "SELECT * FROM devices ORDER BY name", &[]),
        "note": "standalone records / ForgeSoT-shaped import; collection default-off per device (M2)"})).into_response()
}

fn upsert_device(conn: &rusqlite::Connection, body: &Value, source: &str) -> Result<i64, String> {
    let name = s(body, "name");
    if name.is_empty() {
        return Err("device name required".into());
    }
    let (issues, _) = render::scan_variables(&body.get("vars").cloned().unwrap_or(json!({})));
    if !issues.is_empty() {
        return Err(format!(
            "plaintext secret rejected: {}",
            issues[0]["message"]
        ));
    }
    let now = db::now();
    if body.get("password").is_some() || body.get("credential").is_some() {
        return Err("plaintext credentials are never accepted; use credential_ref".into());
    }
    conn.execute(
        "INSERT INTO devices(name,site,country,role,tags_json,vendor,os_family,mgmt_ip,vars_json,source,created,updated,ssh_host,ssh_port,ssh_username,credential_ref)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11,?12,?13,?14,?15)
         ON CONFLICT(name) DO UPDATE SET site=?2,country=?3,role=?4,tags_json=?5,vendor=?6,
           os_family=?7,mgmt_ip=?8,vars_json=?9,source=?10,updated=?11,
           ssh_host=CASE WHEN ?12<>'' THEN ?12 ELSE ssh_host END,
           ssh_username=CASE WHEN ?14<>'' THEN ?14 ELSE ssh_username END,
           credential_ref=CASE WHEN ?15<>'' THEN ?15 ELSE credential_ref END",
        rusqlite::params![name, s(body, "site"), s(body, "country"), s(body, "role"),
            body.get("tags").cloned().unwrap_or(json!([])).to_string(),
            s(body, "vendor"), s(body, "os_family"), s(body, "mgmt_ip"),
            body.get("vars").cloned().unwrap_or(json!({})).to_string(), source, now,
            s(body, "ssh_host"), body["ssh_port"].as_i64().unwrap_or(22),
            s(body, "ssh_username"), s(body, "credential_ref")])
        .map_err(|e| e.to_string())?;
    conn.query_row(
        "SELECT id FROM devices WHERE name=?1",
        rusqlite::params![name],
        |r| r.get(0),
    )
    .map_err(|e| e.to_string())
}

async fn create_device(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    match upsert_device(&conn, &body, "standalone") {
        Ok(id) => {
            db::audit(
                &conn,
                &a.username,
                "device.upsert",
                &format!("device:{}", s(&body, "name")),
                &json!({}),
            );
            (StatusCode::CREATED, Json(device_row(&conn, id).unwrap())).into_response()
        }
        Err(e) => err(StatusCode::BAD_REQUEST, &e),
    }
}

async fn get_device(State(st): State<AppState>, AxPath(id): AxPath<i64>) -> Response {
    let conn = st.db.0.lock().unwrap();
    match device_detail(&conn, id) {
        Some(d) => Json(d).into_response(),
        None => err(StatusCode::NOT_FOUND, "device not found"),
    }
}

async fn delete_device(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let n = conn
        .execute("DELETE FROM devices WHERE id=?1", rusqlite::params![id])
        .unwrap_or(0);
    if n == 0 {
        return err(StatusCode::NOT_FOUND, "device not found");
    }
    db::audit(
        &conn,
        &a.username,
        "device.delete",
        &format!("device:{id}"),
        &json!({}),
    );
    Json(json!({"ok": true})).into_response()
}

/// ForgeSoT-shaped import (no live connection in M1, labelled as such).
/// Accepts {devices:[{name, site:{name,country}|"site", role, tags, vendor,
/// os_family|platform, mgmt_ip|primary_ip, vars|custom_fields}]}.
async fn import_forgesot(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let Some(devices) = body["devices"].as_array() else {
        return err(
            StatusCode::BAD_REQUEST,
            "expected {devices:[...]} ForgeSoT-shaped JSON",
        );
    };
    let conn = st.db.0.lock().unwrap();
    let (mut imported, mut errors) = (0, vec![]);
    for d in devices {
        let site = d["site"]["name"]
            .as_str()
            .map(|x| x.to_string())
            .unwrap_or_else(|| s(d, "site"));
        let country = d["site"]["country"]
            .as_str()
            .map(|x| x.to_string())
            .unwrap_or_else(|| s(d, "country"));
        let normalized = json!({
            "name": s(d, "name"), "site": site, "country": country,
            "role": if s(d, "role").is_empty() { s(d, "device_role") } else { s(d, "role") },
            "tags": d.get("tags").cloned().unwrap_or(json!([])),
            "vendor": s(d, "vendor"),
            "os_family": if s(d, "os_family").is_empty() { s(d, "platform") } else { s(d, "os_family") },
            "mgmt_ip": if s(d, "mgmt_ip").is_empty() { s(d, "primary_ip") } else { s(d, "mgmt_ip") },
            "vars": d.get("vars").or_else(|| d.get("custom_fields")).cloned().unwrap_or(json!({})),
        });
        match upsert_device(&conn, &normalized, "forgesot-import") {
            Ok(_) => imported += 1,
            Err(e) => errors.push(json!({"device": s(d, "name"), "error": e})),
        }
    }
    db::audit(
        &conn,
        &a.username,
        "device.import",
        "import:forgesot",
        &json!({"imported": imported, "errors": errors.len()}),
    );
    Json(json!({"imported": imported, "errors": errors,
        "note": "ForgeSoT-shaped JSON import only; no live ForgeSoT connection yet"}))
    .into_response()
}

async fn list_sites(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    Json(json!({"sites": db::rows_to_json(&conn,
        "SELECT site, country, COUNT(*) AS devices FROM devices WHERE site<>'' GROUP BY site,country ORDER BY site",
        &[])})).into_response()
}

fn layer_vars(conn: &rusqlite::Connection, scope_type: &str, scope_key: &str) -> Value {
    conn.query_row(
        "SELECT vars_json FROM variable_layers WHERE scope_type=?1 AND scope_key=?2",
        rusqlite::params![scope_type, scope_key],
        |r| r.get::<_, String>(0),
    )
    .ok()
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or(json!({}))
}

/// global -> site -> role -> device vars -> device layer
fn merged_vars(conn: &rusqlite::Connection, device: &Value) -> Value {
    let mut out = json!({});
    out = render::deep_merge(out, layer_vars(conn, "global", ""));
    if !s(device, "site").is_empty() {
        out = render::deep_merge(out, layer_vars(conn, "site", &s(device, "site")));
    }
    if !s(device, "role").is_empty() {
        out = render::deep_merge(out, layer_vars(conn, "role", &s(device, "role")));
    }
    out = render::deep_merge(out, device["vars"].clone());
    out = render::deep_merge(out, layer_vars(conn, "device", &s(device, "name")));
    out
}

async fn list_variables(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    Json(json!({"layers": db::rows_to_json(&conn,
        "SELECT scope_type,scope_key,vars_json,updated_by,updated FROM variable_layers ORDER BY scope_type,scope_key",
        &[]), "order": "global -> site -> role -> device vars -> device layer"})).into_response()
}

async fn put_variables(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath((scope_type, scope_key)): AxPath<(String, String)>,
    Json(body): Json<Value>,
) -> Response {
    if !["global", "site", "role", "device"].contains(&scope_type.as_str()) {
        return err(
            StatusCode::BAD_REQUEST,
            "scope_type must be global|site|role|device",
        );
    }
    let vars = body.get("vars").cloned().unwrap_or(body.clone());
    let (issues, _) = render::scan_variables(&vars);
    if !issues.is_empty() {
        return err_issues(issues);
    }
    let key = if scope_type == "global" {
        String::new()
    } else {
        scope_key
    };
    let conn = st.db.0.lock().unwrap();
    let _ = conn.execute(
        "INSERT INTO variable_layers(scope_type,scope_key,vars_json,updated_by,updated)
         VALUES(?1,?2,?3,?4,?5) ON CONFLICT(scope_type,scope_key)
         DO UPDATE SET vars_json=?3,updated_by=?4,updated=?5",
        rusqlite::params![scope_type, key, vars.to_string(), a.username, db::now()],
    );
    db::audit(
        &conn,
        &a.username,
        "variables.put",
        &format!("variables:{scope_type}/{key}"),
        &json!({}),
    );
    Json(json!({"scope_type": scope_type, "scope_key": key, "vars": vars})).into_response()
}

async fn get_variables(
    State(st): State<AppState>,
    AxPath((scope_type, scope_key)): AxPath<(String, String)>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let key = if scope_type == "global" {
        String::new()
    } else {
        scope_key.clone()
    };
    Json(json!({"scope_type": scope_type, "scope_key": key,
                "vars": layer_vars(&conn, &scope_type, &key)}))
    .into_response()
}

async fn delete_variables(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath((scope_type, scope_key)): AxPath<(String, String)>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let key = if scope_type == "global" {
        String::new()
    } else {
        scope_key
    };
    let _ = conn.execute(
        "DELETE FROM variable_layers WHERE scope_type=?1 AND scope_key=?2",
        rusqlite::params![scope_type, key],
    );
    db::audit(
        &conn,
        &a.username,
        "variables.delete",
        &format!("variables:{scope_type}/{key}"),
        &json!({}),
    );
    Json(json!({"ok": true})).into_response()
}

// ---------- render / diff / baselines ----------

async fn render_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let Some(template_id) = body["template_id"].as_i64() else {
        return err(StatusCode::BAD_REQUEST, "template_id required");
    };
    let conn = st.db.0.lock().unwrap();
    let Some((t, version, text)) = template_body(&conn, template_id, body["version"].as_i64())
    else {
        return err(StatusCode::NOT_FOUND, "template/version not found");
    };
    // target devices: explicit device_id, selector, template selector, or vars-only preview
    let devices: Vec<Value> = if let Some(did) = body["device_id"].as_i64() {
        match device_row(&conn, did) {
            Some(d) => vec![d],
            None => return err(StatusCode::NOT_FOUND, "device not found"),
        }
    } else if body.get("selector").is_some() || body["all_matching"].as_bool().unwrap_or(false) {
        let sel = body
            .get("selector")
            .cloned()
            .unwrap_or_else(|| t["selector"].clone());
        db::rows_to_json(&conn, "SELECT * FROM devices ORDER BY name", &[])
            .into_iter()
            .filter(|d| selector_matches(&sel, d))
            .collect()
    } else {
        vec![
            json!({"id": Value::Null, "name": s(&body, "device_name"), "site": "",
                    "country": "", "role": "", "tags": [], "vendor": s(&t, "vendor"),
                    "os_family": s(&t, "os_family"), "mgmt_ip": "", "vars": {}}),
        ]
    };
    if devices.is_empty() {
        return err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "selector matched no devices (loud failure, not empty success)",
        );
    }
    let baseline_text: Option<String> = if let Some(bid) = body["baseline_id"].as_i64() {
        conn.query_row(
            "SELECT text_redacted FROM baselines WHERE id=?1",
            rusqlite::params![bid],
            |r| r.get::<_, String>(0),
        )
        .ok()
    } else {
        body["baseline_text"].as_str().map(|x| x.to_string())
    };
    let features: Vec<String> = t["features"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|f| f.as_str().map(|x| x.to_string()))
        .collect();
    let store = body["store"].as_bool().unwrap_or(true);
    let mut results = vec![];
    for device in &devices {
        let mut vars = merged_vars(&conn, device);
        if let Some(extra) = body.get("extra_vars") {
            vars = render::deep_merge(vars, extra.clone());
        }
        if let Some(v) = body.get("vars") {
            vars = render::deep_merge(vars, v.clone());
        }
        let ctx = render::render_context(device, vars);
        let validation = render::validate_template(&text, &ctx);
        let cap_vendor = if s(device, "vendor").is_empty() {
            s(&t, "vendor")
        } else {
            s(device, "vendor")
        };
        let cap_os = if s(device, "os_family").is_empty() {
            s(&t, "os_family")
        } else {
            s(device, "os_family")
        };
        let cap = capability::check_features(&cap_vendor, &cap_os, &features);
        match render::render_template(&text, &ctx) {
            Ok(out) => {
                let hash = render::sha256_hex(&out.text);
                let mut render_id = Value::Null;
                if store {
                    let _ = conn.execute(
                        "INSERT INTO renders(template_id,template_version,device_id,device_name,redacted_text,hash,secret_refs_json,variable_snapshot_json,validation_json,created_by,created)
                         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                        rusqlite::params![template_id, version, device["id"].as_i64(),
                            s(device, "name"), out.text, hash,
                            Value::Array(out.secret_refs.clone()).to_string(),
                            render::redact_variables(&ctx).to_string(),
                            validation.to_string(), a.username, db::now()]);
                    render_id = json!(conn.last_insert_rowid());
                }
                let mut entry = json!({
                    "render_id": render_id, "device": s(device, "name"),
                    "template_id": template_id, "template_version": version,
                    "redacted_text": out.text, "hash": hash,
                    "secret_refs": out.secret_refs,
                    "secrets": "redacted; references only, no vault in M1",
                    "validation": validation, "capability": cap,
                    "capability_validated": cap["capability_validated"]});
                if let Some(base) = &baseline_text {
                    entry["diff"] = render::diff_configs(base, &out.text);
                }
                results.push(entry);
            }
            Err(issues) => {
                db::audit(
                    &conn,
                    &a.username,
                    "render.failed",
                    &format!("template:{}", s(&t, "name")),
                    &json!({"device": s(device, "name"), "issues": issues.len()}),
                );
                return err_issues(issues);
            }
        }
    }
    db::audit(
        &conn,
        &a.username,
        "render",
        &format!("template:{}", s(&t, "name")),
        &json!({"version": version, "devices": results.len(), "stored": store}),
    );
    Json(json!({"renders": results})).into_response()
}

async fn list_renders(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    Json(json!({"renders": db::rows_to_json(&conn,
        "SELECT id,template_id,template_version,device_id,device_name,hash,secret_refs_json,created_by,created
         FROM renders ORDER BY id DESC LIMIT 100", &[])})).into_response()
}

async fn get_render(State(st): State<AppState>, AxPath(id): AxPath<i64>) -> Response {
    let conn = st.db.0.lock().unwrap();
    match db::rows_to_json(&conn, "SELECT * FROM renders WHERE id=?1", &[&id])
        .into_iter()
        .next()
    {
        Some(r) => Json(r).into_response(),
        None => err(StatusCode::NOT_FOUND, "render not found"),
    }
}

async fn diff_ep(Json(body): Json<Value>) -> Response {
    let (Some(base), Some(intended)) = (
        body["baseline_text"].as_str(),
        body["intended_text"].as_str(),
    ) else {
        return err(
            StatusCode::BAD_REQUEST,
            "baseline_text and intended_text required",
        );
    };
    Json(render::diff_configs(base, intended)).into_response()
}

async fn create_baseline(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let Some(text) = body["text"].as_str() else {
        return err(
            StatusCode::BAD_REQUEST,
            "text required (supplied baseline; no device collection in M1)",
        );
    };
    let conn = st.db.0.lock().unwrap();
    // store REDACTED only; original hash kept as precondition fingerprint
    let _ = conn.execute(
        "INSERT INTO baselines(device_id,name,text_redacted,original_hash,created_by,created)
         VALUES(?1,?2,?3,?4,?5,?6)",
        rusqlite::params![
            body["device_id"].as_i64(),
            if s(&body, "name").is_empty() {
                "baseline".into()
            } else {
                s(&body, "name")
            },
            render::redact_config(text),
            render::sha256_hex(text),
            a.username,
            db::now()
        ],
    );
    let id = conn.last_insert_rowid();
    db::audit(
        &conn,
        &a.username,
        "baseline.create",
        &format!("baseline:{id}"),
        &json!({}),
    );
    (
        StatusCode::CREATED,
        Json(json!({"id": id, "stored": "redacted only",
        "original_hash": render::sha256_hex(text)})),
    )
        .into_response()
}

async fn list_baselines(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    Json(json!({"baselines": db::rows_to_json(&conn,
        "SELECT id,device_id,name,original_hash,created_by,created FROM baselines ORDER BY id DESC",
        &[])}))
    .into_response()
}

// ---------- M2: collection / backup / drift / search ----------

fn setting_i64(conn: &rusqlite::Connection, key: &str, default: i64) -> i64 {
    db::get_setting(conn, key)
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn backup_key_or_503(st: &AppState) -> Result<Arc<crypto::BackupKey>, Response> {
    match &st.backup_key {
        Ok(k) => Ok(k.clone()),
        Err(e) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": e, "kind": "backup_key_unavailable"})),
        )
            .into_response()),
    }
}

async fn put_collection_config(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    // plaintext credentials are refused, references only
    for k in ["password", "credential", "secret", "private_key"] {
        if body.get(k).is_some() {
            return err(
                StatusCode::BAD_REQUEST,
                "plaintext credentials are never accepted; use credential_ref env:NAME, file:/path, or keyfile:/path",
            );
        }
    }
    let conn = st.db.0.lock().unwrap();
    let Some(d) = device_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "device not found");
    };
    let get_s = |k: &str| -> String {
        if body.get(k).is_some() {
            s(&body, k)
        } else {
            s(&d, k)
        }
    };
    let get_i = |k: &str, cur: i64| -> i64 { body[k].as_i64().unwrap_or(cur) };
    let enabled = body["enabled"]
        .as_bool()
        .unwrap_or(d["collection_enabled"].as_i64().unwrap_or(0) == 1);
    let interval = get_i(
        "interval_secs",
        d["collection_interval_secs"].as_i64().unwrap_or(0),
    );
    let timeout = get_i(
        "timeout_secs",
        d["collection_timeout_secs"].as_i64().unwrap_or(30),
    );
    let port = get_i("ssh_port", d["ssh_port"].as_i64().unwrap_or(22));
    let policy = {
        let p = get_s("host_key_policy");
        if p.is_empty() {
            "tofu".to_string()
        } else {
            p
        }
    };
    if !["tofu", "pinned"].contains(&policy.as_str()) {
        return err(
            StatusCode::BAD_REQUEST,
            "host_key_policy must be tofu|pinned",
        );
    }
    if !(1..=65535).contains(&port) {
        return err(StatusCode::BAD_REQUEST, "ssh_port out of range");
    }
    if !(1..=300).contains(&timeout) {
        return err(StatusCode::BAD_REQUEST, "timeout_secs must be 1..=300");
    }
    if interval != 0 && interval < 10 {
        return err(
            StatusCode::BAD_REQUEST,
            "interval_secs must be 0 (manual only) or >= 10",
        );
    }
    let credential_ref = get_s("credential_ref");
    if enabled {
        if credential_ref.is_empty() {
            return err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "cannot enable collection without credential_ref (env:/file:/keyfile:/vault://)",
            );
        }
        if normalize::family_for(&s(&d, "vendor"), &s(&d, "os_family")).is_none() {
            return err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "vendor/OS is UNSUPPORTED for collection (no allowlisted command/parser); refusing to enable",
            );
        }
        if policy == "pinned" && get_s("host_key_fingerprint").is_empty() {
            return err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "host_key_policy=pinned requires host_key_fingerprint",
            );
        }
    }
    let next = if enabled && interval > 0 {
        Some(db::now() + interval)
    } else {
        None
    };
    let _ = conn.execute(
        "UPDATE devices SET collection_enabled=?1, collection_interval_secs=?2,
           collection_timeout_secs=?3, ssh_host=?4, ssh_port=?5, ssh_username=?6,
           credential_ref=?7, host_key_policy=?8, host_key_fingerprint=?9,
           next_collection_at=?10, updated=?11 WHERE id=?12",
        rusqlite::params![
            enabled as i64,
            interval,
            timeout,
            get_s("ssh_host"),
            port,
            get_s("ssh_username"),
            credential_ref,
            policy,
            get_s("host_key_fingerprint"),
            next,
            db::now(),
            id
        ],
    );
    db::audit(
        &conn,
        &a.username,
        "collection.config",
        &format!("device:{}", s(&d, "name")),
        &json!({"enabled": enabled, "interval_secs": interval, "host_key_policy": policy,
                "credential_ref_kind": credential_ref.split(':').next().unwrap_or("")}),
    );
    Json(device_detail(&conn, id).unwrap()).into_response()
}

fn latest_backup(conn: &rusqlite::Connection, device_id: i64) -> Option<Value> {
    db::rows_to_json(
        conn,
        "SELECT b.*, d.name AS device_name FROM backups b JOIN devices d ON d.id=b.device_id
         WHERE b.device_id=?1 ORDER BY b.version DESC LIMIT 1",
        &[&device_id],
    )
    .into_iter()
    .next()
}

fn latest_drift(conn: &rusqlite::Connection, device_id: i64) -> Option<Value> {
    db::rows_to_json(
        conn,
        "SELECT * FROM drift_results WHERE device_id=?1 ORDER BY id DESC LIMIT 1",
        &[&device_id],
    )
    .into_iter()
    .next()
}

fn device_detail(conn: &rusqlite::Connection, id: i64) -> Option<Value> {
    let mut d = device_row(conn, id)?;
    let fam = normalize::family_for(&s(&d, "vendor"), &s(&d, "os_family"));
    d["collection"] = json!({
        "enabled": d["collection_enabled"].as_i64().unwrap_or(0) == 1,
        "default": "off; explicit per-device enablement required",
        "command": fam.map(|f| f.collect_command()),
        "parser_label": if fam.is_some() { normalize::PARSER_LABEL } else { "unsupported" },
        "last_status": d["last_collection_status"],
        "last_at": d["last_collection_at"],
        "last_error": d["last_collection_error"],
        "next_at": d["next_collection_at"],
    });
    d["latest_backup"] = latest_backup(conn, id).unwrap_or(Value::Null);
    d["latest_drift"] = latest_drift(conn, id).unwrap_or(Value::Null);
    Some(d)
}

/// Retention: keep newest keep_n versions and/or younger than keep_days
/// (0 = no age limit). Never prune pinned or the latest version.
/// Returns (backups_deleted, blobs_deleted).
fn prune_retention(conn: &rusqlite::Connection, device_id: Option<i64>) -> (usize, usize) {
    let keep_n = setting_i64(conn, "retention_keep_n", 20).max(1);
    let keep_days = setting_i64(conn, "retention_keep_days", 90);
    let cutoff = if keep_days > 0 {
        db::now() - keep_days * 86400
    } else {
        0
    };
    let devices: Vec<i64> = match device_id {
        Some(d) => vec![d],
        None => db::rows_to_json(conn, "SELECT id FROM devices", &[])
            .iter()
            .filter_map(|r| r["id"].as_i64())
            .collect(),
    };
    let mut deleted = 0usize;
    for did in devices {
        let rows = db::rows_to_json(
            conn,
            "SELECT id, version, pinned, created FROM backups WHERE device_id=?1 ORDER BY version DESC",
            &[&did],
        );
        for (idx, r) in rows.iter().enumerate() {
            let is_latest = idx == 0;
            let pinned = r["pinned"].as_i64().unwrap_or(0) == 1;
            let beyond_n = (idx as i64) >= keep_n;
            let too_old = keep_days > 0 && r["created"].as_i64().unwrap_or(0) < cutoff;
            if !is_latest && !pinned && (beyond_n || too_old) {
                let bid = r["id"].as_i64().unwrap_or(0);
                let _ = conn.execute(
                    "DELETE FROM config_search WHERE backup_id=?1",
                    rusqlite::params![bid],
                );
                deleted += conn
                    .execute("DELETE FROM backups WHERE id=?1", rusqlite::params![bid])
                    .unwrap_or(0);
            }
        }
    }
    // refcount blobs: delete ciphertext no backup references anymore
    let blobs_deleted = conn
        .execute(
            "DELETE FROM backup_blobs WHERE hash NOT IN (SELECT blob_hash FROM backups)",
            [],
        )
        .unwrap_or(0);
    (deleted, blobs_deleted)
}

/// Shared manual/scheduled collection. Returns (status, json).
async fn collect_device(
    st: &AppState,
    device_id: i64,
    actor: &str,
    trigger: &str,
) -> (StatusCode, Value) {
    {
        let mut set = st.in_flight.lock().unwrap();
        if !set.insert(device_id) {
            return (
                StatusCode::CONFLICT,
                json!({"error": "collection already in flight for this device (per-device lock)",
                       "kind": "in_flight"}),
            );
        }
    }
    let result = collect_device_inner(st, device_id, actor, trigger).await;
    st.in_flight.lock().unwrap().remove(&device_id);
    result
}

async fn collect_device_inner(
    st: &AppState,
    device_id: i64,
    actor: &str,
    trigger: &str,
) -> (StatusCode, Value) {
    let started = db::now();
    // Load + validate under lock, then release it during SSH.
    let (device, command, key) = {
        let conn = st.db.0.lock().unwrap();
        let Some(d) = device_row(&conn, device_id) else {
            return (StatusCode::NOT_FOUND, json!({"error": "device not found"}));
        };
        if d["collection_enabled"].as_i64().unwrap_or(0) != 1 {
            return (
                StatusCode::CONFLICT,
                json!({"error": "collection is disabled for this device (default-off); enable it explicitly first",
                       "kind": "collection_disabled"}),
            );
        }
        let Some(fam) = normalize::family_for(&s(&d, "vendor"), &s(&d, "os_family")) else {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "vendor/OS UNSUPPORTED for collection; no allowlisted command",
                       "kind": "unsupported_vendor", "state": "UNSUPPORTED"}),
            );
        };
        let key = match backup_key_or_503(st) {
            Ok(k) => k,
            Err(resp) => {
                let _ = resp;
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"error": st.backup_key.as_ref().err().cloned().unwrap_or_default(),
                           "kind": "backup_key_unavailable"}),
                );
            }
        };
        (d, fam.collect_command(), key)
    };
    let host = {
        let h = s(&device, "ssh_host");
        if !h.is_empty() {
            h
        } else {
            s(&device, "mgmt_ip")
                .split('/')
                .next()
                .unwrap_or("")
                .to_string()
        }
    };
    let record_failure = |st: &AppState, kind: &str, message: &str| {
        let conn = st.db.0.lock().unwrap();
        let interval = device["collection_interval_secs"].as_i64().unwrap_or(0);
        let _ = conn.execute(
            "UPDATE devices SET last_collection_at=?1, last_collection_status='failed',
               last_collection_error=?2, next_collection_at=?3 WHERE id=?4",
            rusqlite::params![
                db::now(),
                format!("{kind}: {message}"),
                if interval > 0 {
                    Some(db::now() + interval)
                } else {
                    None
                },
                device_id
            ],
        );
        let _ = conn.execute(
            "INSERT INTO collections(device_id,actor,trigger,command,status,error_kind,error,started,finished)
             VALUES(?1,?2,?3,?4,'failed',?5,?6,?7,?8)",
            rusqlite::params![device_id, actor, trigger, command, kind, message, started, db::now()],
        );
        db::audit(
            &conn,
            actor,
            "collection.failed",
            &format!("device:{}", s(&device, "name")),
            &json!({"trigger": trigger, "command": command, "kind": kind}),
        );
    };
    if host.is_empty() {
        record_failure(st, "connect_failed", "no ssh_host or mgmt_ip configured");
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "no ssh_host or mgmt_ip configured", "kind": "connect_failed"}),
        );
    }
    let (username, credential) = match collect::resolve_credential(
        &s(&device, "credential_ref"),
        &s(&device, "ssh_username"),
    ) {
        Ok(v) => v,
        Err(e) => {
            record_failure(st, e.kind, &e.message);
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": e.message, "kind": e.kind, "previous_backup_untouched": true}),
            );
        }
    };
    let expected_fp = {
        let fp = s(&device, "host_key_fingerprint");
        if fp.is_empty() {
            None
        } else {
            Some(fp)
        }
    };
    let target = collect::SshTarget {
        host: host.clone(),
        port: device["ssh_port"].as_i64().unwrap_or(22) as u16,
        username,
        credential,
        host_key_policy: {
            let p = s(&device, "host_key_policy");
            if p.is_empty() {
                "tofu".into()
            } else {
                p
            }
        },
        expected_fingerprint: expected_fp,
        timeout: std::time::Duration::from_secs(
            device["collection_timeout_secs"]
                .as_i64()
                .unwrap_or(30)
                .clamp(1, 300) as u64,
        ),
    };
    match collect::ssh_collect(&target, command).await {
        Err(e) => {
            record_failure(st, e.kind, &e.message);
            (
                StatusCode::BAD_GATEWAY,
                json!({"error": e.message, "kind": e.kind,
                       "device": s(&device, "name"), "command": command,
                       "previous_backup_untouched": true,
                       "note": "failed collection never becomes empty config"}),
            )
        }
        Ok(outcome) => {
            let conn = st.db.0.lock().unwrap();
            let hash = render::sha256_hex(&outcome.config);
            let normalized = normalize::normalize(
                &outcome.config,
                &s(&device, "vendor"),
                &s(&device, "os_family"),
            );
            let normalized_hash = render::sha256_hex(&normalized.text());
            let latest = latest_backup(&conn, device_id);
            let unchanged = latest
                .as_ref()
                .map(|b| b["blob_hash"].as_str() == Some(hash.as_str()))
                .unwrap_or(false);
            let (backup_id, version) = if unchanged {
                (
                    latest.as_ref().unwrap()["id"].as_i64().unwrap_or(0),
                    latest.as_ref().unwrap()["version"].as_i64().unwrap_or(0),
                )
            } else {
                let (nonce, ct) = key.encrypt(outcome.config.as_bytes(), hash.as_bytes());
                let _ = conn.execute(
                    "INSERT OR IGNORE INTO backup_blobs(hash,nonce,ciphertext,size,created)
                     VALUES(?1,?2,?3,?4,?5)",
                    rusqlite::params![hash, nonce, ct, outcome.config.len() as i64, db::now()],
                );
                let version = latest
                    .as_ref()
                    .map(|b| b["version"].as_i64().unwrap_or(0) + 1)
                    .unwrap_or(1);
                let _ = conn.execute(
                    "INSERT INTO backups(device_id,blob_hash,version,command,collected_by,normalized_hash,masked_regions,pinned,created)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,0,?8)",
                    rusqlite::params![
                        device_id,
                        hash,
                        version,
                        command,
                        actor,
                        normalized_hash,
                        normalized.masked_regions as i64,
                        db::now()
                    ],
                );
                let bid = conn.last_insert_rowid();
                // FTS5 over REDACTED normalized text only, never raw plaintext
                let _ = conn.execute(
                    "INSERT INTO config_search(device_name,backup_id,redacted_text) VALUES(?1,?2,?3)",
                    rusqlite::params![s(&device, "name"), bid, normalized.text()],
                );
                (bid, version)
            };
            let interval = device["collection_interval_secs"].as_i64().unwrap_or(0);
            let _ = conn.execute(
                "UPDATE devices SET last_collection_at=?1, last_collection_status='ok',
                   last_collection_error='', next_collection_at=?2,
                   host_key_fingerprint=CASE WHEN ?3<>'' THEN ?3 ELSE host_key_fingerprint END
                 WHERE id=?4",
                rusqlite::params![
                    db::now(),
                    if interval > 0 {
                        Some(db::now() + interval)
                    } else {
                        None
                    },
                    if outcome.host_key_newly_pinned {
                        outcome.fingerprint.clone()
                    } else {
                        String::new()
                    },
                    device_id
                ],
            );
            let _ = conn.execute(
                "INSERT INTO collections(device_id,actor,trigger,command,status,backup_id,started,finished)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                rusqlite::params![
                    device_id,
                    actor,
                    trigger,
                    command,
                    if unchanged { "unchanged" } else { "ok" },
                    backup_id,
                    started,
                    db::now()
                ],
            );
            if outcome.host_key_newly_pinned {
                db::audit(
                    &conn,
                    actor,
                    "host_key.pinned",
                    &format!("device:{}", s(&device, "name")),
                    &json!({"fingerprint": outcome.fingerprint, "policy": "tofu-first-seen"}),
                );
            }
            db::audit(
                &conn,
                actor,
                "collection.ok",
                &format!("device:{}", s(&device, "name")),
                &json!({"trigger": trigger, "command": command, "backup_id": backup_id,
                        "version": version, "unchanged": unchanged,
                        "masked_regions": normalized.masked_regions}),
            );
            let (pruned, _) = prune_retention(&conn, Some(device_id));
            (
                StatusCode::OK,
                json!({"ok": true, "device": s(&device, "name"), "command": command,
                       "backup_id": backup_id, "version": version, "unchanged": unchanged,
                       "config_hash": hash, "masked_regions": normalized.masked_regions,
                       "host_key_fingerprint": outcome.fingerprint,
                       "host_key_newly_pinned": outcome.host_key_newly_pinned,
                       "parser_label": normalize::PARSER_LABEL,
                       "retention_pruned": pruned,
                       "stored": "AES-256-GCM encrypted, content-addressed; redacted text indexed for search"}),
            )
        }
    }
}

async fn collect_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let (code, body) = collect_device(&st, id, &a.username, "manual").await;
    (code, Json(body)).into_response()
}

async fn list_collections(
    State(st): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let rows = match q.get("device_id").and_then(|v| v.parse::<i64>().ok()) {
        Some(did) => db::rows_to_json(
            &conn,
            "SELECT c.*, d.name AS device_name FROM collections c JOIN devices d ON d.id=c.device_id
             WHERE c.device_id=?1 ORDER BY c.id DESC LIMIT 100",
            &[&did],
        ),
        None => db::rows_to_json(
            &conn,
            "SELECT c.*, d.name AS device_name FROM collections c JOIN devices d ON d.id=c.device_id
             ORDER BY c.id DESC LIMIT 100",
            &[],
        ),
    };
    Json(json!({"collections": rows})).into_response()
}

// ---------- backups ----------

fn backup_row(conn: &rusqlite::Connection, id: i64) -> Option<Value> {
    db::rows_to_json(
        conn,
        "SELECT b.*, d.name AS device_name, d.vendor, d.os_family
         FROM backups b JOIN devices d ON d.id=b.device_id WHERE b.id=?1",
        &[&id],
    )
    .into_iter()
    .next()
}

/// Decrypt a backup. Raw plaintext stays in memory; callers must only
/// return redacted/normalized derivatives.
fn decrypt_backup(
    st: &AppState,
    conn: &rusqlite::Connection,
    backup: &Value,
) -> Result<String, Response> {
    let key = backup_key_or_503(st)?;
    let hash = backup["blob_hash"].as_str().unwrap_or("");
    let (nonce, ct): (Vec<u8>, Vec<u8>) = conn
        .query_row(
            "SELECT nonce,ciphertext FROM backup_blobs WHERE hash=?1",
            rusqlite::params![hash],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| err(StatusCode::NOT_FOUND, "backup blob missing (corrupt store)"))?;
    let plain = key.decrypt(&nonce, &ct, hash.as_bytes()).map_err(|e| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": e, "kind": "decrypt_failed"})),
        )
            .into_response()
    })?;
    if render::sha256_hex(std::str::from_utf8(&plain).unwrap_or("")) != hash {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "backup integrity check failed: decrypted content hash mismatch",
        ));
    }
    Ok(String::from_utf8_lossy(&plain).to_string())
}

fn require_operator(a: &Actor) -> Result<(), Response> {
    if a.role == "viewer" {
        return Err(err(
            StatusCode::FORBIDDEN,
            "backup content (even redacted) requires operator or admin; viewer sees metadata only",
        ));
    }
    Ok(())
}

async fn list_backups(
    State(st): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let rows = match q.get("device_id").and_then(|v| v.parse::<i64>().ok()) {
        Some(did) => db::rows_to_json(
            &conn,
            "SELECT b.*, d.name AS device_name FROM backups b JOIN devices d ON d.id=b.device_id
             WHERE b.device_id=?1 ORDER BY b.version DESC",
            &[&did],
        ),
        None => db::rows_to_json(
            &conn,
            "SELECT b.*, d.name AS device_name FROM backups b JOIN devices d ON d.id=b.device_id
             ORDER BY b.id DESC LIMIT 200",
            &[],
        ),
    };
    Json(json!({"backups": rows,
        "note": "metadata only; content is AES-256-GCM encrypted, redacted derivatives via /api/backups/{id} (operator+)"}))
    .into_response()
}

async fn get_backup(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    if let Err(e) = require_operator(&a) {
        return e;
    }
    let conn = st.db.0.lock().unwrap();
    let Some(b) = backup_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "backup not found");
    };
    let raw = match decrypt_backup(&st, &conn, &b) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let normalized = normalize::normalize(&raw, &s(&b, "vendor"), &s(&b, "os_family"));
    db::audit(
        &conn,
        &a.username,
        "backup.read",
        &format!("backup:{id}"),
        &json!({"device": s(&b, "device_name"), "version": b["version"], "form": "redacted-normalized"}),
    );
    Json(
        json!({"backup": b, "redacted_normalized_text": normalized.text(),
        "masked_regions": normalized.masked_regions,
        "parser_label": normalize::PARSER_LABEL,
        "note": "raw config is never returned by the API in M2; redacted normalized form only"}),
    )
    .into_response()
}

async fn backup_diff_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(e) = require_operator(&a) {
        return e;
    }
    let conn = st.db.0.lock().unwrap();
    let Some(b) = backup_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "backup not found");
    };
    let other = match q.get("other_id").and_then(|v| v.parse::<i64>().ok()) {
        Some(oid) => backup_row(&conn, oid),
        None => db::rows_to_json(
            &conn,
            "SELECT b.*, d.name AS device_name, d.vendor, d.os_family FROM backups b
             JOIN devices d ON d.id=b.device_id
             WHERE b.device_id=?1 AND b.version<?2 ORDER BY b.version DESC LIMIT 1",
            &[
                &b["device_id"].as_i64().unwrap_or(0),
                &b["version"].as_i64().unwrap_or(0),
            ],
        )
        .into_iter()
        .next(),
    };
    let Some(other) = other else {
        return err(
            StatusCode::NOT_FOUND,
            "no previous/other backup to diff against",
        );
    };
    let raw_new = match decrypt_backup(&st, &conn, &b) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let raw_old = match decrypt_backup(&st, &conn, &other) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let n_new = normalize::normalize(&raw_new, &s(&b, "vendor"), &s(&b, "os_family"));
    let n_old = normalize::normalize(&raw_old, &s(&other, "vendor"), &s(&other, "os_family"));
    db::audit(
        &conn,
        &a.username,
        "backup.diff",
        &format!("backup:{id}"),
        &json!({"against": other["id"]}),
    );
    Json(json!({"backup_id": id, "against_id": other["id"],
        "from_version": other["version"], "to_version": b["version"],
        "diff": normalize::diff_normalized(&n_old, &n_new),
        "note": "redacted normalized diff; masked lines never value-compared"}))
    .into_response()
}

async fn verify_restore_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let Some(b) = backup_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "backup not found");
    };
    // Restore-readiness is separate from backup existence: decrypt +
    // integrity hash must both pass with the currently configured key.
    let result = decrypt_backup(&st, &conn, &b);
    let (ready, detail) = match &result {
        Ok(raw) => (
            true,
            format!(
                "decrypts with configured key, content hash verified, {} bytes",
                raw.len()
            ),
        ),
        Err(_) => (
            false,
            "cannot decrypt with configured key (missing/wrong key or corrupt blob)".to_string(),
        ),
    };
    db::audit(
        &conn,
        &a.username,
        "backup.verify_restore",
        &format!("backup:{id}"),
        &json!({"restore_ready": ready}),
    );
    Json(json!({"backup_id": id, "exists": true, "restore_ready": ready, "detail": detail}))
        .into_response()
}

async fn delete_backup(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    if let Err(e) = require_admin(&a) {
        return e;
    }
    let conn = st.db.0.lock().unwrap();
    let Some(b) = backup_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "backup not found");
    };
    if b["pinned"].as_i64().unwrap_or(0) == 1 {
        return err(
            StatusCode::CONFLICT,
            "backup is pinned (referenced by a plan); refusing to delete",
        );
    }
    let _ = conn.execute(
        "DELETE FROM config_search WHERE backup_id=?1",
        rusqlite::params![id],
    );
    let _ = conn.execute("DELETE FROM backups WHERE id=?1", rusqlite::params![id]);
    let blobs = conn
        .execute(
            "DELETE FROM backup_blobs WHERE hash NOT IN (SELECT blob_hash FROM backups)",
            [],
        )
        .unwrap_or(0);
    db::audit(
        &conn,
        &a.username,
        "backup.delete",
        &format!("backup:{id}"),
        &json!({"blobs_crypto_shredded": blobs}),
    );
    Json(json!({"ok": true, "blobs_deleted": blobs})).into_response()
}

async fn prune_backups_ep(State(st): State<AppState>, Extension(a): Extension<Actor>) -> Response {
    if let Err(e) = require_admin(&a) {
        return e;
    }
    let conn = st.db.0.lock().unwrap();
    let (deleted, blobs) = prune_retention(&conn, None);
    db::audit(
        &conn,
        &a.username,
        "backup.prune",
        "backups",
        &json!({"deleted": deleted, "blobs_deleted": blobs,
                "keep_n": setting_i64(&conn, "retention_keep_n", 20),
                "keep_days": setting_i64(&conn, "retention_keep_days", 90)}),
    );
    Json(json!({"ok": true, "backups_deleted": deleted, "blobs_deleted": blobs})).into_response()
}

// ---------- drift ----------

fn compute_drift(
    st: &AppState,
    conn: &rusqlite::Connection,
    device: &Value,
    template_id: Option<i64>,
    render_id: Option<i64>,
    actor: &str,
) -> Result<Value, Response> {
    let device_id = device["id"].as_i64().unwrap_or(0);
    let fam = normalize::family_for(&s(device, "vendor"), &s(device, "os_family"));
    let backup = latest_backup(conn, device_id);
    let ttl = setting_i64(conn, "staleness_ttl_secs", 86400);
    let age = backup
        .as_ref()
        .map(|b| db::now() - b["created"].as_i64().unwrap_or(0))
        .unwrap_or(0);
    // Intended: explicit render, fresh render from template, or latest stored render
    let (intended_text, used_render_id, used_template_id) = if let Some(rid) = render_id {
        let t: Option<String> = conn
            .query_row(
                "SELECT redacted_text FROM renders WHERE id=?1",
                rusqlite::params![rid],
                |r| r.get(0),
            )
            .ok();
        (t, Some(rid), template_id)
    } else if let Some(tid) = template_id {
        match template_body(conn, tid, None) {
            Some((_t, _v, text)) => {
                let ctx = render::render_context(device, merged_vars(conn, device));
                match render::render_template(&text, &ctx) {
                    Ok(out) => (Some(out.text), None, Some(tid)),
                    Err(issues) => return Err(err_issues(issues)),
                }
            }
            None => return Err(err(StatusCode::NOT_FOUND, "template not found")),
        }
    } else {
        let row = db::rows_to_json(
            conn,
            "SELECT id, template_id, redacted_text FROM renders WHERE device_id=?1 ORDER BY id DESC LIMIT 1",
            &[&device_id],
        )
        .into_iter()
        .next();
        match row {
            Some(r) => (
                r["redacted_text"].as_str().map(|x| x.to_string()),
                r["id"].as_i64(),
                r["template_id"].as_i64(),
            ),
            None => (None, None, None),
        }
    };
    let (added, removed, masked, detail) = match (&backup, &intended_text) {
        (Some(b), Some(intended)) if fam.is_some() => {
            let raw = decrypt_backup(st, conn, b)?;
            let actual = normalize::normalize(&raw, &s(device, "vendor"), &s(device, "os_family"));
            let intended_n =
                normalize::normalize(intended, &s(device, "vendor"), &s(device, "os_family"));
            let diff = normalize::diff_normalized(&intended_n, &actual);
            let masked = actual.masked_regions + intended_n.masked_regions;
            (
                diff["added"].as_u64().unwrap_or(0) as usize,
                diff["removed"].as_u64().unwrap_or(0) as usize,
                masked,
                diff,
            )
        }
        _ => (0, 0, 0, json!({"sections": []})),
    };
    let (state, reason) = normalize::drift_state(
        fam.is_some(),
        backup.is_some(),
        age,
        ttl,
        intended_text.is_some(),
        added,
        removed,
        masked,
    );
    let _ = conn.execute(
        "INSERT INTO drift_results(device_id,backup_id,render_id,template_id,state,reason,masked_regions,added,removed,detail_json,computed_by,computed)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        rusqlite::params![
            device_id,
            backup.as_ref().and_then(|b| b["id"].as_i64()),
            used_render_id,
            used_template_id,
            state,
            reason,
            masked as i64,
            added as i64,
            removed as i64,
            detail.to_string(),
            actor,
            db::now()
        ],
    );
    let id = conn.last_insert_rowid();
    db::audit(
        conn,
        actor,
        "drift.compute",
        &format!("device:{}", s(device, "name")),
        &json!({"state": state, "added": added, "removed": removed, "masked_regions": masked}),
    );
    Ok(json!({
        "id": id, "device_id": device_id, "device": s(device, "name"),
        "state": state, "reason": reason,
        "added": added, "removed": removed, "masked_regions": masked,
        "backup_id": backup.as_ref().and_then(|b| b["id"].as_i64()),
        "backup_age_secs": if backup.is_some() { json!(age) } else { Value::Null },
        "staleness_ttl_secs": ttl,
        "render_id": used_render_id, "template_id": used_template_id,
        "parser_label": if fam.is_some() { normalize::PARSER_LABEL } else { "unsupported" },
        "collection_status": device["last_collection_status"],
        "detail": detail,
        "note": "drift only (M2); compliance verdicts are M3 and remain UNKNOWN here"
    }))
}

async fn compute_drift_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let Some(device_id) = body["device_id"].as_i64() else {
        return err(StatusCode::BAD_REQUEST, "device_id required");
    };
    let conn = st.db.0.lock().unwrap();
    let Some(device) = device_row(&conn, device_id) else {
        return err(StatusCode::NOT_FOUND, "device not found");
    };
    match compute_drift(
        &st,
        &conn,
        &device,
        body["template_id"].as_i64(),
        body["render_id"].as_i64(),
        &a.username,
    ) {
        Ok(v) => Json(v).into_response(),
        Err(e) => e,
    }
}

async fn list_drift(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    let devices = db::rows_to_json(&conn, "SELECT * FROM devices ORDER BY name", &[]);
    let mut out = vec![];
    for d in &devices {
        let did = d["id"].as_i64().unwrap_or(0);
        let fam = normalize::family_for(&s(d, "vendor"), &s(d, "os_family"));
        let latest = latest_drift(&conn, did);
        out.push(json!({
            "device_id": did, "device": s(d, "name"),
            "vendor": s(d, "vendor"), "os_family": s(d, "os_family"),
            "collection_enabled": d["collection_enabled"].as_i64().unwrap_or(0) == 1,
            "collection_status": d["last_collection_status"],
            "last_collection_at": d["last_collection_at"],
            "state": latest.as_ref().map(|l| l["state"].clone()).unwrap_or_else(|| {
                if fam.is_none() { json!("UNSUPPORTED") } else { json!("UNKNOWN") }
            }),
            "reason": latest.as_ref().map(|l| l["reason"].clone())
                .unwrap_or_else(|| json!("drift not computed yet")),
            "latest": latest,
        }));
    }
    Json(json!({"drift": out,
        "states": ["PASS", "DRIFT", "UNKNOWN", "STALE", "UNSUPPORTED"],
        "note": "UNKNOWN/STALE/UNSUPPORTED are never shown as PASS"}))
    .into_response()
}

async fn device_drift_ep(State(st): State<AppState>, AxPath(id): AxPath<i64>) -> Response {
    let conn = st.db.0.lock().unwrap();
    if device_row(&conn, id).is_none() {
        return err(StatusCode::NOT_FOUND, "device not found");
    }
    match latest_drift(&conn, id) {
        Some(d) => Json(d).into_response(),
        None => Json(json!({"device_id": id, "state": "UNKNOWN",
            "reason": "drift not computed yet (POST /api/drift)"}))
        .into_response(),
    }
}

// ---------- search (FTS5, redacted only) ----------

async fn search_ep(
    State(st): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(query) = q.get("q").filter(|v| !v.trim().is_empty()) else {
        return err(StatusCode::BAD_REQUEST, "q query parameter required");
    };
    // Quote each term: user input can never become FTS5 operators.
    let fts_query = query
        .split_whitespace()
        .map(|t| format!("\"{}\"", t.replace('"', "")))
        .collect::<Vec<_>>()
        .join(" ");
    let limit: i64 = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50)
        .min(200);
    let conn = st.db.0.lock().unwrap();
    let rows = db::rows_to_json(
        &conn,
        "SELECT device_name, backup_id,
                snippet(config_search, 2, '[', ']', '…', 12) AS snippet
         FROM config_search WHERE config_search MATCH ?1 LIMIT ?2",
        &[&fts_query, &limit],
    );
    Json(json!({"query": query, "results": rows,
        "note": "search index holds redacted normalized text only; raw config is never indexed"}))
    .into_response()
}

// ---------- settings ----------

async fn get_settings_ep(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    Json(json!({
        "backup_key": match &st.backup_key {
            Ok(_) => json!({"configured": true}),
            Err(e) => json!({"configured": false, "error": e}),
        },
        "staleness_ttl_secs": setting_i64(&conn, "staleness_ttl_secs", 86400),
        "retention_keep_n": setting_i64(&conn, "retention_keep_n", 20),
        "retention_keep_days": setting_i64(&conn, "retention_keep_days", 90),
        "collection": "read-only SSH, default-off per device, allowlisted show/display command only",
        "ssh_transport": "russh (pure Rust), host-key pinned/TOFU, no accept-all mode",
    }))
    .into_response()
}

async fn put_settings_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    if let Err(e) = require_admin(&a) {
        return e;
    }
    let conn = st.db.0.lock().unwrap();
    for (key, min, max) in [
        ("staleness_ttl_secs", 0i64, 30 * 86400i64),
        ("retention_keep_n", 1, 1000),
        ("retention_keep_days", 0, 3650),
    ] {
        if let Some(v) = body[key].as_i64() {
            if !(min..=max).contains(&v) {
                return err(
                    StatusCode::BAD_REQUEST,
                    &format!("{key} must be {min}..={max}"),
                );
            }
            db::set_setting(&conn, key, &v.to_string());
        }
    }
    db::audit(&conn, &a.username, "settings.put", "settings", &body);
    Json(json!({"ok": true,
        "staleness_ttl_secs": setting_i64(&conn, "staleness_ttl_secs", 86400),
        "retention_keep_n": setting_i64(&conn, "retention_keep_n", 20),
        "retention_keep_days": setting_i64(&conn, "retention_keep_days", 90)}))
    .into_response()
}

// ---------- capability / audit / health / openapi ----------

async fn capability_matrix() -> Response {
    Json(capability::matrix().clone()).into_response()
}

async fn capability_plugin(AxPath(plugin): AxPath<String>) -> Response {
    match capability::matrix()["plugins"].get(&plugin) {
        Some(p) => Json(json!({"plugin": plugin, "detail": p,
            "matrix_version": capability::matrix()["matrix_version"],
            "provenance": capability::matrix()["provenance"]}))
        .into_response(),
        None => err(
            StatusCode::NOT_FOUND,
            "plugin not in capability matrix (UNKNOWN, not assumed)",
        ),
    }
}

async fn capability_check(Json(body): Json<Value>) -> Response {
    let feature = s(&body, "feature");
    if feature.is_empty() {
        return err(StatusCode::BAD_REQUEST, "feature required");
    }
    let plugin = body["plugin"].as_str().map(|x| x.to_string()).or_else(|| {
        capability::plugin_for(&s(&body, "vendor"), &s(&body, "os_family")).map(|x| x.to_string())
    });
    let verdict = capability::check(plugin.as_deref(), &feature);
    if verdict["loud_failure"].as_bool().unwrap_or(false) {
        (StatusCode::UNPROCESSABLE_ENTITY, Json(verdict)).into_response()
    } else {
        Json(verdict).into_response()
    }
}

async fn list_audit(
    State(st): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let limit: i64 = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .min(500);
    let conn = st.db.0.lock().unwrap();
    Json(json!({"audit": db::rows_to_json(&conn,
        "SELECT * FROM audit ORDER BY id DESC LIMIT ?1", &[&limit])}))
    .into_response()
}

async fn health(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    let count = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0);
    let drift_counts = db::rows_to_json(
        &conn,
        "SELECT state, COUNT(*) AS n FROM drift_results WHERE id IN
         (SELECT MAX(id) FROM drift_results GROUP BY device_id) GROUP BY state",
        &[],
    );
    Json(
        json!({"status": "ok", "service": "forgectm", "version": env!("CARGO_PKG_VERSION"),
        "milestone": "M2", "mode": if st.ui_enabled { "gui+api" } else { "api-only" },
        "gui": st.ui_enabled, "db": "sqlite-wal",
        "templates": count("SELECT COUNT(*) FROM templates"),
        "devices": count("SELECT COUNT(*) FROM devices"),
        "renders": count("SELECT COUNT(*) FROM renders"),
        "backups": count("SELECT COUNT(*) FROM backups"),
        "collection_enabled_devices": count("SELECT COUNT(*) FROM devices WHERE collection_enabled=1"),
        "drift_latest_by_state": drift_counts,
        "backup_key_configured": st.backup_key.is_ok(),
        "backup_key_error": st.backup_key.as_ref().err(),
        "capability_matrix_version": capability::matrix()["matrix_version"],
        "not_in_m2": ["compliance/remediation (M3)", "push via RunForge (M4)",
                      "ZTP (M5)", "live ForgeSoT/RunForge/vault"]}),
    )
    .into_response()
}

const ROUTES: &[(&str, &str, &str)] = &[
    (
        "POST",
        "/api/auth/login",
        "Login -> session token (only unauthenticated route)",
    ),
    ("GET", "/api/auth/me", "Current actor"),
    ("POST", "/api/auth/change-password", "Change own password"),
    ("GET", "/api/users", "List users (admin)"),
    ("POST", "/api/users", "Create user (admin)"),
    ("GET", "/api/tokens", "List own API tokens"),
    ("POST", "/api/tokens", "Create API token (shown once)"),
    ("DELETE", "/api/tokens/{id}", "Revoke API token"),
    ("GET", "/api/health", "Health + mode + counts"),
    ("GET", "/api/openapi.json", "OpenAPI 3 spec"),
    ("GET", "/api/docs", "API docs page"),
    ("GET", "/api/templates", "List templates"),
    ("POST", "/api/templates", "Create template (v1)"),
    ("GET", "/api/templates/{id}", "Template + versions"),
    (
        "PUT",
        "/api/templates/{id}",
        "Update metadata and/or new version",
    ),
    ("DELETE", "/api/templates/{id}", "Delete template"),
    (
        "GET",
        "/api/templates/{id}/versions/{version}",
        "One template version body",
    ),
    (
        "POST",
        "/api/templates/{id}/validate",
        "Syntax/missing-vars/secret-refs/capability validation",
    ),
    ("GET", "/api/devices", "List standalone/imported devices"),
    ("POST", "/api/devices", "Create/update device record"),
    ("GET", "/api/devices/{id}", "Device detail"),
    ("DELETE", "/api/devices/{id}", "Delete device record"),
    (
        "POST",
        "/api/import/forgesot",
        "ForgeSoT-shaped JSON import (no live connection in M1)",
    ),
    ("GET", "/api/sites", "Sites derived from devices"),
    ("GET", "/api/variables", "Variable layers"),
    (
        "GET",
        "/api/variables/{scope}/{key}",
        "One variable layer (global key: -)",
    ),
    (
        "PUT",
        "/api/variables/{scope}/{key}",
        "Set variable layer global|site|role|device",
    ),
    (
        "DELETE",
        "/api/variables/{scope}/{key}",
        "Delete variable layer",
    ),
    (
        "POST",
        "/api/render",
        "Render redacted intended config (+ optional diff)",
    ),
    ("GET", "/api/renders", "Stored renders (redacted)"),
    ("GET", "/api/renders/{id}", "One stored render"),
    (
        "POST",
        "/api/diff",
        "Diff baseline vs intended (redacted, non-diffable secret lines)",
    ),
    ("GET", "/api/baselines", "Stored baselines (redacted)"),
    (
        "POST",
        "/api/baselines",
        "Store supplied baseline (redacted only)",
    ),
    (
        "GET",
        "/api/capability-matrix",
        "Migrated capability matrix + provenance",
    ),
    (
        "GET",
        "/api/capability-matrix/{plugin}",
        "One plugin's capabilities",
    ),
    (
        "POST",
        "/api/capability/check",
        "Check feature; unsupported = 422 loud failure",
    ),
    (
        "PUT",
        "/api/devices/{id}/collection",
        "Configure collection (default-off, credential_ref, host-key policy)",
    ),
    (
        "POST",
        "/api/devices/{id}/collect",
        "Collect now (read-only SSH, allowlisted command)",
    ),
    (
        "GET",
        "/api/devices/{id}/drift",
        "Latest drift result for device",
    ),
    (
        "GET",
        "/api/collections",
        "Collection attempts history (?device_id=)",
    ),
    ("GET", "/api/backups", "Backup metadata (?device_id=)"),
    (
        "GET",
        "/api/backups/{id}",
        "Backup redacted normalized text (operator+, audited)",
    ),
    (
        "GET",
        "/api/backups/{id}/diff",
        "Redacted diff vs previous/other backup (operator+)",
    ),
    (
        "POST",
        "/api/backups/{id}/verify-restore",
        "Decrypt+integrity check; restore-readiness",
    ),
    (
        "DELETE",
        "/api/backups/{id}",
        "Delete backup (admin, pinned refused)",
    ),
    (
        "POST",
        "/api/backups/prune",
        "Run retention pruning (admin)",
    ),
    (
        "POST",
        "/api/drift",
        "Compute drift intended vs latest backup",
    ),
    ("GET", "/api/drift", "Latest drift state per device"),
    (
        "GET",
        "/api/search",
        "Config search over redacted text only (?q=)",
    ),
    (
        "GET",
        "/api/settings",
        "Collection/retention/staleness/backup-key status",
    ),
    ("PUT", "/api/settings", "Update retention/staleness (admin)"),
    ("GET", "/api/audit", "Audit log with actor"),
];

fn openapi() -> Value {
    let mut paths = serde_json::Map::new();
    for (method, path, summary) in ROUTES {
        let entry = paths.entry(path.to_string()).or_insert_with(|| json!({}));
        entry[method.to_lowercase()] = json!({
            "summary": summary,
            "security": if *path == "/api/auth/login" { json!([]) } else { json!([{"bearerAuth": []}]) },
            "responses": {"200": {"description": "ok"}, "401": {"description": "unauthenticated"},
                          "403": {"description": "forbidden"}, "422": {"description": "loud validation failure"}}
        });
    }
    json!({"openapi": "3.0.3",
        "info": {"title": "ForgeCTM API", "version": env!("CARGO_PKG_VERSION"),
                 "description": "M2 templates+render+read-only collection+encrypted backup+drift. Auth on every route except login. GUI is only an API client; same API in serve and serve --no-ui."},
        "paths": paths,
        "components": {"securitySchemes": {"bearerAuth":
            {"type": "http", "scheme": "bearer", "description": "Session token from /api/auth/login or API token"}}}})
}

async fn openapi_ep() -> Response {
    Json(openapi()).into_response()
}

async fn docs_ep() -> Response {
    let mut rows = String::new();
    for (m, p, s) in ROUTES {
        rows.push_str(&format!(
            "<tr><td><b>{m}</b></td><td><code>{p}</code></td><td>{s}</td></tr>"
        ));
    }
    Html(format!("<!doctype html><title>ForgeCTM API</title><style>body{{font-family:system-ui;margin:24px}}table{{border-collapse:collapse}}td{{padding:6px 10px;border-bottom:1px solid #ddd}}</style><h1>ForgeCTM API (M1)</h1><p>Auth: <code>Authorization: Bearer &lt;token&gt;</code> on every route except login. Spec: <code>/api/openapi.json</code></p><table>{rows}</table>")).into_response()
}

async fn gui_root(State(st): State<AppState>) -> Response {
    if st.ui_enabled {
        Html(ui::INDEX_HTML).into_response()
    } else {
        err(
            StatusCode::NOT_FOUND,
            "GUI disabled (--no-ui): API only, see /api/docs",
        )
    }
}

fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/api/auth/login", post(login))
        .route("/api/auth/me", get(me))
        .route("/api/auth/change-password", post(change_password))
        .route("/api/users", get(list_users).post(create_user))
        .route("/api/tokens", get(list_tokens).post(create_token))
        .route("/api/tokens/:id", delete(delete_token))
        .route("/api/health", get(health))
        .route("/api/openapi.json", get(openapi_ep))
        .route("/api/docs", get(docs_ep))
        .route("/api/templates", get(list_templates).post(create_template))
        .route(
            "/api/templates/:id",
            get(get_template)
                .put(update_template)
                .delete(delete_template),
        )
        .route(
            "/api/templates/:id/versions/:version",
            get(get_template_version),
        )
        .route("/api/templates/:id/validate", post(validate_template_ep))
        .route("/api/devices", get(list_devices).post(create_device))
        .route("/api/devices/:id", get(get_device).delete(delete_device))
        .route("/api/import/forgesot", post(import_forgesot))
        .route("/api/sites", get(list_sites))
        .route("/api/variables", get(list_variables))
        .route(
            "/api/variables/:scope/:key",
            get(get_variables)
                .put(put_variables)
                .delete(delete_variables),
        )
        .route("/api/render", post(render_ep))
        .route("/api/renders", get(list_renders))
        .route("/api/renders/:id", get(get_render))
        .route("/api/diff", post(diff_ep))
        .route("/api/baselines", get(list_baselines).post(create_baseline))
        .route("/api/capability-matrix", get(capability_matrix))
        .route("/api/capability-matrix/:plugin", get(capability_plugin))
        .route("/api/capability/check", post(capability_check))
        .route(
            "/api/devices/:id/collection",
            axum::routing::put(put_collection_config),
        )
        .route("/api/devices/:id/collect", post(collect_ep))
        .route("/api/devices/:id/drift", get(device_drift_ep))
        .route("/api/collections", get(list_collections))
        .route("/api/backups", get(list_backups))
        .route("/api/backups/prune", post(prune_backups_ep))
        .route("/api/backups/:id", get(get_backup).delete(delete_backup))
        .route("/api/backups/:id/diff", get(backup_diff_ep))
        .route("/api/backups/:id/verify-restore", post(verify_restore_ep))
        .route("/api/drift", get(list_drift).post(compute_drift_ep))
        .route("/api/search", get(search_ep))
        .route("/api/settings", get(get_settings_ep).put(put_settings_ep))
        .route("/api/audit", get(list_audit))
        .layer(middleware::from_fn_with_state(state.clone(), auth_mw));
    Router::new()
        .route("/", get(gui_root))
        .route("/index.html", get(gui_root))
        .merge(api)
        .with_state(state)
}

fn admin_cli(args: &[String]) -> i32 {
    if args.first().map(|s| s.as_str()) != Some("create-user") {
        eprintln!("usage: forgectm admin create-user --data-dir D --username U --password P --role admin|operator|viewer");
        return 2;
    }
    let data_dir =
        PathBuf::from(arg(args, "--data-dir").unwrap_or_else(|| "./forgectm-data".into()));
    let username = arg(args, "--username").unwrap_or_default();
    let password = arg(args, "--password")
        .or_else(|| std::env::var("FORGECTM_ADMIN_PASSWORD").ok())
        .unwrap_or_default();
    let role = arg(args, "--role").unwrap_or_else(|| "admin".into());
    if username.is_empty() || password.len() < 8 {
        eprintln!("username and password (>=8) required");
        return 2;
    }
    let db = db::open(&data_dir);
    let conn = db.0.lock().unwrap();
    match conn.execute(
        "INSERT INTO users(username,password_hash,role,must_change,created) VALUES(?1,?2,?3,0,?4)",
        rusqlite::params![username, hash_password(&password), role, db::now()],
    ) {
        Ok(_) => {
            db::audit(
                &conn,
                "admin-cli",
                "user.create",
                &format!("user:{username}"),
                &json!({"role": role}),
            );
            println!("user {username} ({role}) created");
            0
        }
        Err(e) => {
            eprintln!("create-user failed: {e}");
            1
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("version") | Some("--version") => {
            println!("forgectm {} (M2)", env!("CARGO_PKG_VERSION"));
        }
        Some("admin") => std::process::exit(admin_cli(&args[2..])),
        Some("fake-device") => {
            // Test fixture only: loopback SSH device answering the
            // allowlisted show commands. Not part of serve.
            let port: u16 = arg(&args, "--port")
                .and_then(|v| v.parse().ok())
                .unwrap_or(12222);
            let config = match arg(&args, "--config-file") {
                Some(f) => std::fs::read_to_string(&f).unwrap_or_else(|e| {
                    eprintln!("cannot read --config-file {f}: {e}");
                    std::process::exit(2);
                }),
                None => "hostname fake-eos\n!\ninterface Management1\n   ip address 10.0.0.1/24\nntp server 10.0.0.10\n".to_string(),
            };
            let opts = collect::FakeDeviceOptions {
                port,
                username: arg(&args, "--username").unwrap_or_else(|| "readonly".into()),
                password: arg(&args, "--password")
                    .or_else(|| std::env::var("FORGECTM_FAKE_PASSWORD").ok())
                    .unwrap_or_else(|| "fake-password".into()),
                config,
                mode: arg(&args, "--mode").unwrap_or_else(|| "ok".into()),
                delay_secs: arg(&args, "--delay-secs")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(10),
            };
            if let Err(e) = collect::run_fake_device(opts).await {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        Some("serve") | None => {
            let ui_enabled = !has(&args, "--no-ui")
                && std::env::var("FORGECTM_UI")
                    .map(|v| v != "off")
                    .unwrap_or(true);
            let bind = arg(&args, "--bind")
                .or_else(|| std::env::var("FORGECTM_BIND").ok())
                .unwrap_or_else(|| "127.0.0.1".into());
            let port: u16 = arg(&args, "--port")
                .or_else(|| std::env::var("FORGECTM_PORT").ok())
                .and_then(|v| v.parse().ok())
                .unwrap_or(8640);
            let data_dir = PathBuf::from(
                arg(&args, "--data-dir")
                    .or_else(|| std::env::var("FORGECTM_DATA_DIR").ok())
                    .unwrap_or_else(|| "./forgectm-data".into()),
            );
            let db = Arc::new(db::open(&data_dir));
            let backup_key = init_backup_key(&db);
            match &backup_key {
                Ok(_) => eprintln!("[forgectm] backup key configured (AES-256-GCM at rest)"),
                Err(e) => eprintln!("[forgectm] WARNING: {e}"),
            }
            let state = AppState {
                db,
                ui_enabled,
                backup_key,
                in_flight: Arc::new(std::sync::Mutex::new(HashSet::new())),
            };
            bootstrap(&state);
            // Scheduled collection: sequential, per-device lock inside
            // collect_device; failures audited, next run = now + interval.
            {
                let sched = state.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        if sched.backup_key.is_err() {
                            continue;
                        }
                        let due: Vec<i64> = {
                            let conn = sched.db.0.lock().unwrap();
                            db::rows_to_json(
                                &conn,
                                "SELECT id FROM devices WHERE collection_enabled=1
                                 AND collection_interval_secs>0
                                 AND next_collection_at IS NOT NULL
                                 AND next_collection_at<=?1 ORDER BY id",
                                &[&db::now()],
                            )
                            .iter()
                            .filter_map(|r| r["id"].as_i64())
                            .collect()
                        };
                        for did in due {
                            let _ = collect_device(&sched, did, "scheduler", "schedule").await;
                        }
                    }
                });
            }
            let listener = tokio::net::TcpListener::bind((bind.as_str(), port))
                .await
                .expect("bind failed");
            eprintln!(
                "[forgectm] M2 {} listening on http://{bind}:{port} data={} auth=required",
                if ui_enabled {
                    "GUI+API"
                } else {
                    "API only (--no-ui)"
                },
                data_dir.display()
            );
            axum::serve(listener, router(state))
                .await
                .expect("server failed");
        }
        Some(other) => {
            eprintln!("unknown command {other}\nusage: forgectm serve [--no-ui] [--bind A] [--port N] [--data-dir D]\n       forgectm admin create-user --data-dir D --username U --password P --role R\n       forgectm fake-device [--port N] [--config-file F] [--mode ok|auth-fail|slow]  (test fixture, loopback)\n       forgectm version");
            std::process::exit(2);
        }
    }
}
