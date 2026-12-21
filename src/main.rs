//! ForgeCTM M5 — templates/render, read-only collection, encrypted backup,
//! drift, compliance, advisory remediation, push plans via RunForge
//! (never direct SSH push), Day-0 ZTP enrollment (default-off).
//! Modes: serve (GUI+API) / serve --no-ui (API only) / admin create-user / version.
//! Auth on every API route; loopback bind by default; API-first.

use axum::{
    extract::{ConnectInfo, Path as AxPath, Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Extension, Json, Router,
};
use forgectm::capability;
use forgectm::collect;
use forgectm::compliance;
use forgectm::crypto;
use forgectm::db::{self, Db};
use forgectm::normalize;
use forgectm::push;
use forgectm::render;
use forgectm::ui;
use forgectm::witness;
use forgectm::ztp;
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
    /// ZTP sliding-window rate limiter: key "ip:<addr>" / "global".
    ztp_rate: Arc<std::sync::Mutex<HashMap<String, Vec<i64>>>>,
    /// True only on the optional HTTPS bootstrap listener.
    ztp_tls: bool,
    /// Human-readable ZTP TLS listener status for health/settings.
    ztp_tls_status: String,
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
    seed_starter_rules(&conn);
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
    if !["admin", "operator", "approver", "viewer"].contains(&role.as_str()) {
        return err(
            StatusCode::BAD_REQUEST,
            "role must be admin|operator|approver|viewer",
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
    let comp_rows = db::rows_to_json(
        conn,
        "SELECT r.*, ru.name AS rule_name, ru.severity, d.name AS device_name
         FROM compliance_results r LEFT JOIN compliance_rules ru ON ru.id=r.rule_id
         JOIN devices d ON d.id=r.device_id
         WHERE r.device_id=?1 AND r.id IN
           (SELECT MAX(id) FROM compliance_results GROUP BY rule_id, device_id)
         ORDER BY ru.severity, ru.name",
        &[&id],
    );
    let comp: Vec<Value> = comp_rows
        .into_iter()
        .map(|r| decorate_result(conn, r))
        .collect();
    let mut comp_counts = serde_json::Map::new();
    for r in &comp {
        let k = r["effective_state"].as_str().unwrap_or("UNKNOWN");
        let n = comp_counts.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
        comp_counts.insert(k.to_string(), json!(n + 1));
    }
    d["compliance"] = json!({"results": comp, "counts_by_effective_state": comp_counts,
        "note": if comp.is_empty() { "not evaluated yet — UNKNOWN, never compliant" } else { "latest per rule; WAIVED is an overlay, never PASS" }});
    sweep_ztp(conn);
    d["ztp_enrollment"] = db::rows_to_json(conn,
        "SELECT id,serial,mac,state,allowlisted,template_id,config_hash,claimed_at,confirmed_by,enrolled_at,rotation_state FROM ztp_enrollments WHERE device_id=?1 ORDER BY id DESC LIMIT 1",
        &[&id]).into_iter().next().unwrap_or(Value::Null);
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
        if !["pre-push-verify", "post-check"].contains(&trigger) {
            let active: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM push_plan_targets WHERE device_id=?1
                 AND state IN ('submitted','executing','verifying')",
                    rusqlite::params![device_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if active > 0 {
                return (
                    StatusCode::CONFLICT,
                    json!({
                    "error": "collection suspended during push window for this device (post-check excepted)",
                    "kind": "push_window"}),
                );
            }
        }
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
            // M3: compliance evaluation hook after successful collection.
            let compliance_run = evaluate_device(
                st,
                &conn,
                &device,
                actor,
                "after-collection",
                Some(normalized.clone()),
            );
            let compliance_states: Vec<Value> = compliance_run["results"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|r| json!({"rule": r["rule_name"], "state": r["effective_state"]}))
                .collect();
            (
                StatusCode::OK,
                json!({"ok": true, "device": s(&device, "name"), "command": command,
                       "backup_id": backup_id, "version": version, "unchanged": unchanged,
                       "config_hash": hash, "masked_regions": normalized.masked_regions,
                       "host_key_fingerprint": outcome.fingerprint,
                       "host_key_newly_pinned": outcome.host_key_newly_pinned,
                       "parser_label": normalize::PARSER_LABEL,
                       "retention_pruned": pruned,
                       "compliance": compliance_states,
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
        "note": "drift (M2); compliance is evaluated separately (M3) — UNKNOWN there is never PASS"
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

// ---------- M3: compliance rules / waivers / advisory remediation ----------

fn seed_starter_rules(conn: &rusqlite::Connection) {
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM compliance_rules", [], |r| r.get(0))
        .unwrap_or(0);
    if count > 0 {
        return;
    }
    for rule in compliance::starter_rules() {
        let _ = insert_rule(conn, &rule, "system", true);
    }
}

fn rule_definition(r: &Value) -> Value {
    json!({
        "name": s(r, "name"), "description": s(r, "description"),
        "severity": if s(r, "severity").is_empty() { "medium".into() } else { s(r, "severity") },
        "rule_type": s(r, "rule_type"), "pattern": s(r, "pattern"),
        "section": s(r, "section"), "value_key": s(r, "value_key"),
        "expected_value": s(r, "expected_value"),
        "presence_only": r["presence_only"].as_bool().unwrap_or(
            r["presence_only"].as_i64().unwrap_or(0) == 1),
        "selector": r.get("selector").cloned().unwrap_or(json!({})),
        "enabled": r["enabled"].as_bool().unwrap_or(r["enabled"].as_i64().unwrap_or(1) == 1),
    })
}

fn insert_rule(
    conn: &rusqlite::Connection,
    body: &Value,
    actor: &str,
    builtin: bool,
) -> Result<i64, String> {
    let def = rule_definition(body);
    let now = db::now();
    conn.execute(
        "INSERT INTO compliance_rules(name,description,severity,rule_type,pattern,section,
           value_key,expected_value,presence_only,selector_json,enabled,builtin,version,
           created_by,created,updated)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,1,?13,?14,?14)",
        rusqlite::params![
            def["name"].as_str().unwrap_or(""),
            def["description"].as_str().unwrap_or(""),
            def["severity"].as_str().unwrap_or("medium"),
            def["rule_type"].as_str().unwrap_or(""),
            def["pattern"].as_str().unwrap_or(""),
            def["section"].as_str().unwrap_or(""),
            def["value_key"].as_str().unwrap_or(""),
            def["expected_value"].as_str().unwrap_or(""),
            def["presence_only"].as_bool().unwrap_or(false) as i64,
            def["selector"].to_string(),
            def["enabled"].as_bool().unwrap_or(true) as i64,
            builtin as i64,
            actor,
            now
        ],
    )
    .map_err(|e| e.to_string())?;
    let id = conn.last_insert_rowid();
    let _ = conn.execute(
        "INSERT INTO compliance_rule_versions(rule_id,version,definition_json,created_by,created)
         VALUES(?1,1,?2,?3,?4)",
        rusqlite::params![id, def.to_string(), actor, now],
    );
    Ok(id)
}

fn rule_row(conn: &rusqlite::Connection, id: i64) -> Option<Value> {
    let mut r = db::rows_to_json(conn, "SELECT * FROM compliance_rules WHERE id=?1", &[&id])
        .into_iter()
        .next()?;
    r["presence_only"] = json!(r["presence_only"].as_i64().unwrap_or(0) == 1);
    r["enabled"] = json!(r["enabled"].as_i64().unwrap_or(0) == 1);
    r["builtin"] = json!(r["builtin"].as_i64().unwrap_or(0) == 1);
    Some(r)
}

async fn list_rules(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    let ids: Vec<i64> = db::rows_to_json(
        &conn,
        "SELECT id FROM compliance_rules ORDER BY severity, name",
        &[],
    )
    .iter()
    .filter_map(|r| r["id"].as_i64())
    .collect();
    let rules: Vec<Value> = ids.iter().filter_map(|id| rule_row(&conn, *id)).collect();
    Json(json!({"rules": rules,
        "rule_types": compliance::RULE_TYPES, "severities": compliance::SEVERITIES,
        "note": "starter rules are EXAMPLES (builtin=1): edit values/selectors or disable. Patterns are substring or glob (*); secret values are never stored in rules"}))
    .into_response()
}

async fn create_rule(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let issues = compliance::validate_rule(&body);
    if !issues.is_empty() {
        return err_issues(issues);
    }
    let conn = st.db.0.lock().unwrap();
    match insert_rule(&conn, &body, &a.username, false) {
        Ok(id) => {
            db::audit(
                &conn,
                &a.username,
                "compliance.rule.create",
                &format!("rule:{}", s(&body, "name")),
                &json!({"version": 1, "rule_type": s(&body, "rule_type")}),
            );
            (StatusCode::CREATED, Json(rule_row(&conn, id).unwrap())).into_response()
        }
        Err(e) => err(StatusCode::CONFLICT, &format!("create rule failed: {e}")),
    }
}

async fn get_rule(State(st): State<AppState>, AxPath(id): AxPath<i64>) -> Response {
    let conn = st.db.0.lock().unwrap();
    match rule_row(&conn, id) {
        Some(r) => {
            let versions = db::rows_to_json(
                &conn,
                "SELECT version, definition, created_by, created FROM compliance_rule_versions
                 WHERE rule_id=?1 ORDER BY version",
                &[&id],
            );
            Json(json!({"rule": r, "versions": versions})).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "rule not found"),
    }
}

async fn update_rule(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let Some(cur) = rule_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "rule not found");
    };
    // merge supplied fields over current definition
    let mut merged = rule_definition(&cur);
    for k in [
        "name",
        "description",
        "severity",
        "rule_type",
        "pattern",
        "section",
        "value_key",
        "expected_value",
        "presence_only",
        "selector",
        "enabled",
    ] {
        if body.get(k).is_some() {
            merged[k] = body[k].clone();
        }
    }
    let issues = compliance::validate_rule(&merged);
    if !issues.is_empty() {
        return err_issues(issues);
    }
    let def = rule_definition(&merged);
    let changed = def != rule_definition(&cur);
    let version = if changed {
        cur["version"].as_i64().unwrap_or(1) + 1
    } else {
        cur["version"].as_i64().unwrap_or(1)
    };
    if let Err(e) = conn.execute(
        "UPDATE compliance_rules SET name=?1,description=?2,severity=?3,rule_type=?4,pattern=?5,
           section=?6,value_key=?7,expected_value=?8,presence_only=?9,selector_json=?10,
           enabled=?11,version=?12,updated=?13 WHERE id=?14",
        rusqlite::params![
            def["name"].as_str().unwrap_or(""),
            def["description"].as_str().unwrap_or(""),
            def["severity"].as_str().unwrap_or("medium"),
            def["rule_type"].as_str().unwrap_or(""),
            def["pattern"].as_str().unwrap_or(""),
            def["section"].as_str().unwrap_or(""),
            def["value_key"].as_str().unwrap_or(""),
            def["expected_value"].as_str().unwrap_or(""),
            def["presence_only"].as_bool().unwrap_or(false) as i64,
            def["selector"].to_string(),
            def["enabled"].as_bool().unwrap_or(true) as i64,
            version,
            db::now(),
            id
        ],
    ) {
        return err(StatusCode::CONFLICT, &format!("update rule failed: {e}"));
    }
    if changed {
        let _ = conn.execute(
            "INSERT INTO compliance_rule_versions(rule_id,version,definition_json,created_by,created)
             VALUES(?1,?2,?3,?4,?5)",
            rusqlite::params![id, version, def.to_string(), a.username, db::now()],
        );
    }
    db::audit(
        &conn,
        &a.username,
        "compliance.rule.update",
        &format!("rule:{}", def["name"].as_str().unwrap_or("")),
        &json!({"version": version, "enabled": def["enabled"]}),
    );
    Json(rule_row(&conn, id).unwrap()).into_response()
}

async fn delete_rule(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let Some(r) = rule_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "rule not found");
    };
    let _ = conn.execute(
        "DELETE FROM compliance_rule_versions WHERE rule_id=?1",
        rusqlite::params![id],
    );
    let _ = conn.execute(
        "DELETE FROM compliance_rules WHERE id=?1",
        rusqlite::params![id],
    );
    db::audit(
        &conn,
        &a.username,
        "compliance.rule.delete",
        &format!("rule:{}", s(&r, "name")),
        &json!({}),
    );
    Json(json!({"ok": true,
        "note": "historical results keep rule_id/version + evidence; disable instead of delete to keep the rule"})).into_response()
}

/// Active waiver for (rule, device), if any. Expired/revoked never apply.
fn active_waiver(conn: &rusqlite::Connection, rule_id: i64, device: &Value) -> Option<Value> {
    let rows = db::rows_to_json(
        conn,
        "SELECT * FROM compliance_waivers WHERE rule_id=?1 AND revoked=0 AND expires>?2
         ORDER BY id DESC",
        &[&rule_id, &db::now()],
    );
    let fam = normalize::family_for(&s(device, "vendor"), &s(device, "os_family"));
    rows.into_iter().find(|w| match w["device_id"].as_i64() {
        Some(did) => did == device["id"].as_i64().unwrap_or(-1),
        None => compliance::selector_applies(&w["selector"], device, fam),
    })
}

fn decorate_result(conn: &rusqlite::Connection, mut r: Value) -> Value {
    let device = device_row(conn, r["device_id"].as_i64().unwrap_or(0))
        .unwrap_or_else(|| json!({"id": r["device_id"], "name": r["device_name"]}));
    let base = r["state"].as_str().unwrap_or("UNKNOWN").to_string();
    let waiver = if base == "PASS" {
        None
    } else {
        active_waiver(conn, r["rule_id"].as_i64().unwrap_or(0), &device)
    };
    r["effective_state"] = json!(if waiver.is_some() { "WAIVED" } else { &base });
    r["waived"] = json!(waiver.is_some());
    r["waiver"] = waiver.unwrap_or(Value::Null);
    r
}

/// Evaluate all enabled applicable rules for one device; store run+results.
/// `norm_override` is used right after collection (config already in hand).
fn evaluate_device(
    st: &AppState,
    conn: &rusqlite::Connection,
    device: &Value,
    actor: &str,
    trigger: &str,
    norm_override: Option<normalize::Normalized>,
) -> Value {
    let device_id = device["id"].as_i64().unwrap_or(0);
    let fam = normalize::family_for(&s(device, "vendor"), &s(device, "os_family"));
    let backup = latest_backup(conn, device_id);
    let ttl = setting_i64(conn, "staleness_ttl_secs", 86400);
    let age = backup
        .as_ref()
        .map(|b| db::now() - b["created"].as_i64().unwrap_or(0))
        .unwrap_or(0);
    let mut decrypt_error: Option<String> = None;
    let norm = match norm_override {
        Some(n) => Some(n),
        None => match (&backup, fam) {
            (Some(b), Some(_)) if age <= ttl => match decrypt_backup(st, conn, b) {
                Ok(raw) => Some(normalize::normalize(
                    &raw,
                    &s(device, "vendor"),
                    &s(device, "os_family"),
                )),
                Err(_) => {
                    decrypt_error = Some(
                        "backup cannot be decrypted with configured key; no verdict claimed".into(),
                    );
                    None
                }
            },
            _ => None,
        },
    };
    let ctx = compliance::EvalContext {
        supported: fam.is_some(),
        has_backup: backup.is_some(),
        backup_age_secs: age,
        staleness_ttl_secs: ttl,
        backup_id: backup.as_ref().and_then(|b| b["id"].as_i64()),
        backup_hash: backup
            .as_ref()
            .and_then(|b| b["blob_hash"].as_str().map(|x| x.to_string())),
        collected_at: backup.as_ref().and_then(|b| b["created"].as_i64()),
    };
    let rule_ids: Vec<i64> = db::rows_to_json(
        conn,
        "SELECT id FROM compliance_rules WHERE enabled=1 ORDER BY id",
        &[],
    )
    .iter()
    .filter_map(|r| r["id"].as_i64())
    .collect();
    let _ = conn.execute(
        "INSERT INTO compliance_runs(trigger,actor,device_id,created) VALUES(?1,?2,?3,?4)",
        rusqlite::params![trigger, actor, device_id, db::now()],
    );
    let run_id = conn.last_insert_rowid();
    let mut results = vec![];
    let mut evaluated_rules = 0;
    for rid in rule_ids {
        let Some(rule) = rule_row(conn, rid) else {
            continue;
        };
        if !compliance::selector_applies(&rule["selector"], device, fam) {
            continue;
        }
        evaluated_rules += 1;
        let mut res = compliance::evaluate(&rule, norm.as_ref(), &ctx);
        if let Some(e) = &decrypt_error {
            if res["state"].as_str() == Some("UNKNOWN") {
                res["reason"] = json!(e);
            }
        }
        let _ = conn.execute(
            "INSERT INTO compliance_results(run_id,rule_id,rule_version,device_id,state,reason,
               evidence_json,backup_id,backup_hash,evaluated)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            rusqlite::params![
                run_id,
                rid,
                rule["version"].as_i64().unwrap_or(1),
                device_id,
                res["state"].as_str().unwrap_or("UNKNOWN"),
                res["reason"].as_str().unwrap_or(""),
                res["evidence"].to_string(),
                ctx.backup_id,
                ctx.backup_hash,
                db::now()
            ],
        );
        let result_id = conn.last_insert_rowid();
        let row = db::rows_to_json(
            conn,
            "SELECT r.*, ru.name AS rule_name, ru.severity, d.name AS device_name
             FROM compliance_results r
             LEFT JOIN compliance_rules ru ON ru.id=r.rule_id
             JOIN devices d ON d.id=r.device_id WHERE r.id=?1",
            &[&result_id],
        )
        .into_iter()
        .next()
        .unwrap_or(res);
        results.push(decorate_result(conn, row));
    }
    let _ = conn.execute(
        "UPDATE compliance_runs SET rules_evaluated=?1, results_count=?2 WHERE id=?3",
        rusqlite::params![evaluated_rules, results.len() as i64, run_id],
    );
    db::audit(
        conn,
        actor,
        "compliance.evaluate",
        &format!("device:{}", s(device, "name")),
        &json!({"trigger": trigger, "run_id": run_id, "results": results.len(),
                "states": results.iter().map(|r| r["effective_state"].clone()).collect::<Vec<_>>() }),
    );
    json!({"run_id": run_id, "device_id": device_id, "device": s(device, "name"),
           "trigger": trigger, "results": results,
           "parser_label": if fam.is_some() { normalize::PARSER_LABEL } else { "unsupported" },
           "note": "PASS/FAIL/UNKNOWN/STALE/UNSUPPORTED; WAIVED is an active-waiver overlay, never PASS"})
}

async fn evaluate_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    if let Some(did) = body["device_id"].as_i64() {
        let Some(device) = device_row(&conn, did) else {
            return err(StatusCode::NOT_FOUND, "device not found");
        };
        return Json(evaluate_device(
            &st,
            &conn,
            &device,
            &a.username,
            "manual",
            None,
        ))
        .into_response();
    }
    let devices = db::rows_to_json(&conn, "SELECT * FROM devices ORDER BY name", &[]);
    let runs: Vec<Value> = devices
        .iter()
        .map(|d| evaluate_device(&st, &conn, d, &a.username, "manual", None))
        .collect();
    Json(json!({"runs": runs})).into_response()
}

async fn list_results(
    State(st): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let latest_only = q.get("latest").map(|v| v != "false").unwrap_or(true);
    let mut sql = String::from(
        "SELECT r.*, ru.name AS rule_name, ru.severity, ru.rule_type, d.name AS device_name
         FROM compliance_results r
         LEFT JOIN compliance_rules ru ON ru.id=r.rule_id
         JOIN devices d ON d.id=r.device_id WHERE 1=1",
    );
    if latest_only {
        sql.push_str(
            " AND r.id IN (SELECT MAX(id) FROM compliance_results GROUP BY rule_id, device_id)",
        );
    }
    let device_id = q.get("device_id").and_then(|v| v.parse::<i64>().ok());
    let rule_id = q.get("rule_id").and_then(|v| v.parse::<i64>().ok());
    if device_id.is_some() {
        sql.push_str(" AND r.device_id=?1");
    }
    if rule_id.is_some() {
        sql.push_str(if device_id.is_some() {
            " AND r.rule_id=?2"
        } else {
            " AND r.rule_id=?1"
        });
    }
    sql.push_str(" ORDER BY d.name, ru.severity, ru.name LIMIT 500");
    let rows = match (device_id, rule_id) {
        (Some(d), Some(r)) => db::rows_to_json(&conn, &sql, &[&d, &r]),
        (Some(d), None) => db::rows_to_json(&conn, &sql, &[&d]),
        (None, Some(r)) => db::rows_to_json(&conn, &sql, &[&r]),
        (None, None) => db::rows_to_json(&conn, &sql, &[]),
    };
    let mut results: Vec<Value> = rows
        .into_iter()
        .map(|r| decorate_result(&conn, r))
        .collect();
    if let Some(want) = q.get("state") {
        results.retain(|r| r["effective_state"].as_str() == Some(want.as_str()));
    }
    let mut counts = serde_json::Map::new();
    for r in &results {
        let k = r["effective_state"].as_str().unwrap_or("UNKNOWN");
        let n = counts.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
        counts.insert(k.to_string(), json!(n + 1));
    }
    Json(json!({"results": results, "counts_by_effective_state": counts,
        "latest_only": latest_only,
        "note": "state = base verdict; effective_state applies active waivers (WAIVED, never PASS)"}))
    .into_response()
}

async fn list_runs(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    Json(json!({"runs": db::rows_to_json(&conn,
        "SELECT r.*, d.name AS device_name FROM compliance_runs r
         LEFT JOIN devices d ON d.id=r.device_id ORDER BY r.id DESC LIMIT 100", &[])}))
    .into_response()
}

// ---------- waivers ----------

async fn list_waivers(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    let now = db::now();
    let rows = db::rows_to_json(
        &conn,
        "SELECT w.*, ru.name AS rule_name, d.name AS device_name
         FROM compliance_waivers w
         LEFT JOIN compliance_rules ru ON ru.id=w.rule_id
         LEFT JOIN devices d ON d.id=w.device_id ORDER BY w.id DESC",
        &[],
    );
    let waivers: Vec<Value> = rows
        .into_iter()
        .map(|mut w| {
            let active =
                w["revoked"].as_i64().unwrap_or(0) == 0 && w["expires"].as_i64().unwrap_or(0) > now;
            w["active"] = json!(active);
            w["state"] = json!(if w["revoked"].as_i64().unwrap_or(0) == 1 {
                "REVOKED"
            } else if active {
                "ACTIVE"
            } else {
                "EXPIRED"
            });
            w
        })
        .collect();
    Json(json!({"waivers": waivers,
        "note": "expired/revoked waivers never apply; waived results show WAIVED, never PASS"}))
    .into_response()
}

async fn create_waiver(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let Some(rule_id) = body["rule_id"].as_i64() else {
        return err(StatusCode::BAD_REQUEST, "rule_id required");
    };
    if s(&body, "reason").is_empty() {
        return err(StatusCode::BAD_REQUEST, "reason required for a waiver");
    }
    let expires = body["expires_at"]
        .as_i64()
        .or_else(|| body["expires_in_secs"].as_i64().map(|n| db::now() + n));
    let Some(expires) = expires else {
        return err(
            StatusCode::BAD_REQUEST,
            "expiry required: expires_at (unix) or expires_in_secs — waivers always expire",
        );
    };
    if expires <= db::now() {
        return err(
            StatusCode::BAD_REQUEST,
            "waiver expiry must be in the future",
        );
    }
    let conn = st.db.0.lock().unwrap();
    if rule_row(&conn, rule_id).is_none() {
        return err(StatusCode::NOT_FOUND, "rule not found");
    }
    if let Some(did) = body["device_id"].as_i64() {
        if device_row(&conn, did).is_none() {
            return err(StatusCode::NOT_FOUND, "device not found");
        }
    }
    let owner = {
        let o = s(&body, "owner");
        if o.is_empty() {
            a.username.clone()
        } else {
            o
        }
    };
    let _ = conn.execute(
        "INSERT INTO compliance_waivers(rule_id,device_id,selector_json,reason,owner,expires,
           revoked,created_by,created) VALUES(?1,?2,?3,?4,?5,?6,0,?7,?8)",
        rusqlite::params![
            rule_id,
            body["device_id"].as_i64(),
            body.get("selector")
                .cloned()
                .unwrap_or(json!({}))
                .to_string(),
            s(&body, "reason"),
            owner,
            expires,
            a.username,
            db::now()
        ],
    );
    let id = conn.last_insert_rowid();
    db::audit(
        &conn,
        &a.username,
        "compliance.waiver.create",
        &format!("waiver:{id}"),
        &json!({"rule_id": rule_id, "device_id": body["device_id"], "expires": expires}),
    );
    let w = db::rows_to_json(
        &conn,
        "SELECT * FROM compliance_waivers WHERE id=?1",
        &[&id],
    )
    .into_iter()
    .next()
    .unwrap_or(json!({}));
    (StatusCode::CREATED, Json(w)).into_response()
}

async fn revoke_waiver(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let n = conn
        .execute(
            "UPDATE compliance_waivers SET revoked=1 WHERE id=?1",
            rusqlite::params![id],
        )
        .unwrap_or(0);
    if n == 0 {
        return err(StatusCode::NOT_FOUND, "waiver not found");
    }
    db::audit(
        &conn,
        &a.username,
        "compliance.waiver.revoke",
        &format!("waiver:{id}"),
        &json!({}),
    );
    Json(json!({"ok": true, "state": "REVOKED"})).into_response()
}

// ---------- advisory remediation plans (no execution in M3) ----------

fn plan_row(conn: &rusqlite::Connection, id: i64) -> Option<Value> {
    db::rows_to_json(
        conn,
        "SELECT p.*, d.name AS device_name FROM remediation_plans p
         JOIN devices d ON d.id=p.device_id WHERE p.id=?1",
        &[&id],
    )
    .into_iter()
    .next()
}

async fn generate_plan_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let Some(device_id) = body["device_id"].as_i64() else {
        return err(StatusCode::BAD_REQUEST, "device_id required");
    };
    let include_drift = body["include_drift"].as_bool().unwrap_or(true);
    let conn = st.db.0.lock().unwrap();
    let Some(device) = device_row(&conn, device_id) else {
        return err(StatusCode::NOT_FOUND, "device not found");
    };
    // Fresh evaluation first so the plan pins current evidence.
    let run = evaluate_device(&st, &conn, &device, &a.username, "remediation", None);
    let fam = normalize::family_for(&s(&device, "vendor"), &s(&device, "os_family"));
    let mut items: Vec<Value> = vec![];
    let mut rule_versions = vec![];
    for r in run["results"].as_array().cloned().unwrap_or_default() {
        if r["state"].as_str() != Some("FAIL") {
            continue;
        }
        // Waived failures are acknowledged: listed, no remediation line.
        if r["waived"].as_bool().unwrap_or(false) {
            items.push(json!({"action": "guidance", "section": "", "line": Value::Null,
                "guidance": format!("rule '{}' FAIL is under an active waiver; no remediation generated",
                    r["rule_name"].as_str().unwrap_or("")),
                "rule_id": r["rule_id"], "rule_name": r["rule_name"], "executable": false}));
            continue;
        }
        if let Some(rule) = rule_row(&conn, r["rule_id"].as_i64().unwrap_or(0)) {
            rule_versions.push(json!({"rule_id": rule["id"], "version": rule["version"]}));
            items.extend(compliance::remediation_for_result(&rule, &r, fam));
        }
    }
    let drift = latest_drift(&conn, device_id);
    if include_drift {
        if let Some(d) = &drift {
            items.extend(compliance::remediation_for_drift(&d["detail"], fam));
        }
    }
    // dedup identical action+section+line
    let mut seen = HashSet::new();
    items.retain(|i| {
        seen.insert(format!(
            "{}|{}|{}|{}",
            i["action"].as_str().unwrap_or(""),
            i["section"].as_str().unwrap_or(""),
            i["line"].as_str().unwrap_or(""),
            i["guidance"].as_str().unwrap_or("")
        ))
    });
    let backup = latest_backup(&conn, device_id);
    let latest_render = db::rows_to_json(
        &conn,
        "SELECT id, hash, template_id, template_version FROM renders
         WHERE device_id=?1 ORDER BY id DESC LIMIT 1",
        &[&device_id],
    )
    .into_iter()
    .next();
    let inputs = json!({
        "device_id": device_id, "device": s(&device, "name"),
        "evaluation_run_id": run["run_id"],
        "rule_versions": rule_versions,
        "backup_id": backup.as_ref().and_then(|b| b["id"].as_i64()),
        "backup_hash": backup.as_ref().and_then(|b| b["blob_hash"].clone().into()),
        "intended_render": latest_render,
        "drift_id": drift.as_ref().and_then(|d| d["id"].as_i64()),
        "drift_state": drift.as_ref().map(|d| d["state"].clone()),
        "include_drift": include_drift,
        "parser_label": if fam.is_some() { normalize::PARSER_LABEL } else { "unsupported" },
    });
    let mut diff_text = String::from(
        "! ForgeCTM remediation plan — ADVISORY ONLY (M3), not executable,\n\
         ! never sent to a device. Parser: simulated_fixture_tested.\n",
    );
    for i in &items {
        let section = i["section"].as_str().unwrap_or("");
        if !section.is_empty() && section != "global" {
            diff_text.push_str(&format!("! section: {section}\n"));
        }
        match i["action"].as_str().unwrap_or("") {
            "add" | "replace" => {
                diff_text.push_str(&format!("+ {}\n", i["line"].as_str().unwrap_or("")))
            }
            "remove" => diff_text.push_str(&format!("- {}\n", i["line"].as_str().unwrap_or(""))),
            _ => diff_text.push_str(&format!("! {}\n", i["guidance"].as_str().unwrap_or(""))),
        }
    }
    // belt and braces: export/diff text is redacted even though items
    // are built from redacted evidence and secret lines are never emitted
    let diff_text = render::redact_config(&diff_text);
    let hash = render::sha256_hex(
        &json!({"inputs": inputs, "items": items, "diff_text": diff_text}).to_string(),
    );
    let version = conn
        .query_row(
            "SELECT COALESCE(MAX(version),0)+1 FROM remediation_plans WHERE device_id=?1",
            rusqlite::params![device_id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(1);
    let _ = conn.execute(
        "INSERT INTO remediation_plans(device_id,version,hash,advisory,executable,inputs_json,
           items_json,diff_text,created_by,created) VALUES(?1,?2,?3,1,0,?4,?5,?6,?7,?8)",
        rusqlite::params![
            device_id,
            version,
            hash,
            inputs.to_string(),
            Value::Array(items.clone()).to_string(),
            diff_text,
            a.username,
            db::now()
        ],
    );
    let id = conn.last_insert_rowid();
    db::audit(
        &conn,
        &a.username,
        "remediation.plan.generate",
        &format!("device:{}", s(&device, "name")),
        &json!({"plan_id": id, "version": version, "hash": hash, "items": items.len(),
                "advisory": true, "executable": false}),
    );
    let mut plan = plan_row(&conn, id).unwrap_or(json!({}));
    plan["advisory"] = json!(true);
    plan["executable"] = json!(false);
    plan["label"] = json!(
        "ADVISORY ONLY — not executable, never sent to a device in M3 (push is M4 via RunForge)"
    );
    (StatusCode::CREATED, Json(plan)).into_response()
}

async fn list_plans(
    State(st): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let rows = match q.get("device_id").and_then(|v| v.parse::<i64>().ok()) {
        Some(did) => db::rows_to_json(
            &conn,
            "SELECT p.*, d.name AS device_name FROM remediation_plans p
             JOIN devices d ON d.id=p.device_id WHERE p.device_id=?1 ORDER BY p.version DESC",
            &[&did],
        ),
        None => db::rows_to_json(
            &conn,
            "SELECT p.*, d.name AS device_name FROM remediation_plans p
             JOIN devices d ON d.id=p.device_id ORDER BY p.id DESC LIMIT 100",
            &[],
        ),
    };
    Json(json!({"plans": rows, "advisory": true, "executable": false})).into_response()
}

async fn get_plan(State(st): State<AppState>, AxPath(id): AxPath<i64>) -> Response {
    let conn = st.db.0.lock().unwrap();
    match plan_row(&conn, id) {
        Some(mut p) => {
            p["advisory"] = json!(true);
            p["executable"] = json!(false);
            Json(p).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "remediation plan not found"),
    }
}

async fn export_plan(State(st): State<AppState>, AxPath(id): AxPath<i64>) -> Response {
    let conn = st.db.0.lock().unwrap();
    match plan_row(&conn, id) {
        Some(p) => {
            let text = format!(
                "! ForgeCTM remediation plan #{} v{} device={} hash={}\n\
                 ! ADVISORY ONLY — not executable, redacted export\n{}",
                p["id"],
                p["version"],
                p["device_name"].as_str().unwrap_or(""),
                p["hash"].as_str().unwrap_or(""),
                render::redact_config(p["diff_text"].as_str().unwrap_or(""))
            );
            ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "remediation plan not found"),
    }
}

fn compliance_counts(conn: &rusqlite::Connection) -> Value {
    let rows = db::rows_to_json(
        conn,
        "SELECT r.*, d.name AS device_name FROM compliance_results r
         JOIN devices d ON d.id=r.device_id
         WHERE r.id IN (SELECT MAX(id) FROM compliance_results GROUP BY rule_id, device_id)",
        &[],
    );
    let mut counts = serde_json::Map::new();
    for r in rows {
        let d = decorate_result(conn, r);
        let k = d["effective_state"].as_str().unwrap_or("UNKNOWN");
        let n = counts.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
        counts.insert(k.to_string(), json!(n + 1));
    }
    Value::Object(counts)
}

// ---------- M4: push plans via RunForge (never direct SSH push) ----------

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(T[(b[0] >> 2) as usize] as char);
        out.push(T[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(b[2] & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn push_event(
    conn: &rusqlite::Connection,
    plan_id: i64,
    device_id: Option<i64>,
    event: &str,
    actor: &str,
    detail: &Value,
) {
    let _ = conn.execute(
        "INSERT INTO push_events(plan_id,device_id,event,actor,detail_json,created) VALUES(?1,?2,?3,?4,?5,?6)",
        rusqlite::params![plan_id, device_id, event, actor, detail.to_string(), db::now()],
    );
    db::audit(
        conn,
        actor,
        &format!("push_plan.{event}"),
        &format!("push_plan:{plan_id}"),
        detail,
    );
}

fn push_plan_row(conn: &rusqlite::Connection, id: i64) -> Option<Value> {
    db::rows_to_json(conn, "SELECT * FROM push_plans WHERE id=?1", &[&id])
        .into_iter()
        .next()
}

fn push_targets(conn: &rusqlite::Connection, plan_id: i64) -> Vec<Value> {
    db::rows_to_json(
        conn,
        "SELECT t.*, d.name AS device_name, d.vendor, d.os_family, d.mgmt_ip, d.site, d.role
         FROM push_plan_targets t JOIN devices d ON d.id=t.device_id
         WHERE t.plan_id=?1 ORDER BY t.wave, d.name",
        &[&plan_id],
    )
}

fn push_plan_detail(conn: &rusqlite::Connection, id: i64) -> Option<Value> {
    let mut p = push_plan_row(conn, id)?;
    let targets: Vec<Value> = push_targets(conn, id)
        .into_iter()
        .map(|t| {
            let m = &t["manifest"];
            json!({
                "id": t["id"], "device_id": t["device_id"], "device_name": t["device_name"],
                "vendor": t["vendor"], "os_family": t["os_family"], "wave": t["wave"],
                "state": t["state"], "artifact_id": t["artifact_id"],
                "artifact_hash": m["artifact"]["hash"], "manifest_hash": t["manifest_hash"],
                "pre_push_backup_id": t["pre_backup_id"],
                "pre_push_backup_hash": t["pre_backup_hash"],
                "intended_hash": t["intended_hash"],
                "rollback_method": m["rollback"]["method"],
                "rollback_supported": m["rollback"]["supported"],
                "capability_label": m["execution"]["capability_label"],
                "execution_method": m["execution"]["method"],
                "runforge_execution_id": t["runforge_execution_id"],
                "post_backup_id": t["post_backup_id"],
                "post_check_state": t["post_check_state"], "error": t["error"],
            })
        })
        .collect();
    p["targets"] = json!(targets);
    p["events"] = json!(db::rows_to_json(
        conn,
        "SELECT e.*, d.name AS device_name FROM push_events e
         LEFT JOIN devices d ON d.id=e.device_id WHERE e.plan_id=?1 ORDER BY e.id",
        &[&id],
    ));
    p["witness"] = witness_public(conn, id);
    p["gate_label"] = p["witness"]["gate_label"].clone();
    p["simulated_capability_ack_required"] = json!(true);
    p["capability_label"] = json!(push::CAPABILITY_LABEL);
    p["approval_execution_verified_note"] =
        json!("approval != execution != verified; completed only after post-check collection");
    Some(p)
}

/// Crypto-shred expired artifacts; expire plans whose artifacts died
/// before execution finished. Returns plans expired by this sweep.
fn sweep_expired_artifacts(conn: &rusqlite::Connection, actor: &str) -> i64 {
    let now = db::now();
    let rows = db::rows_to_json(
        conn,
        "SELECT id, plan_id FROM push_artifacts WHERE shredded=0 AND expires_at<=?1",
        &[&now],
    );
    let mut plans = HashSet::new();
    for r in &rows {
        let _ = conn.execute(
            "UPDATE push_artifacts SET shredded=1, ciphertext=X'', wrapped_dek=X'', nonce=X'', wrapped_dek_nonce=X'' WHERE id=?1",
            rusqlite::params![r["id"].as_i64().unwrap_or(0)],
        );
        plans.insert(r["plan_id"].as_i64().unwrap_or(0));
    }
    let mut expired = 0;
    for pid in plans {
        if let Some(p) = push_plan_row(conn, pid) {
            let state = s(&p, "state");
            if ["draft", "simulation", "awaiting_approval", "approved"].contains(&state.as_str()) {
                let _ = conn.execute(
                    "UPDATE push_plans SET state='expired', updated=?1 WHERE id=?2",
                    rusqlite::params![now, pid],
                );
                let _ = conn.execute(
                    "UPDATE push_plan_targets SET state='expired', updated=?1 WHERE plan_id=?2 AND state IN ('pending','approved')",
                    rusqlite::params![now, pid],
                );
                push_event(
                    conn,
                    pid,
                    None,
                    "expired",
                    actor,
                    &json!({"reason": "artifact TTL expired before execution; crypto-shredded; re-approval requires a new plan"}),
                );
                expired += 1;
            }
        }
    }
    expired
}

fn transition_plan(
    conn: &rusqlite::Connection,
    plan_id: i64,
    to: &str,
    actor: &str,
    detail: &Value,
) -> Result<(), Response> {
    let p = push_plan_row(conn, plan_id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "push plan not found"))?;
    let from = s(&p, "state");
    if from != to && !push::can_transition(&from, to) {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("illegal lifecycle transition {from} -> {to}"),
        ));
    }
    let _ = conn.execute(
        "UPDATE push_plans SET state=?1, updated=?2 WHERE id=?3",
        rusqlite::params![to, db::now(), plan_id],
    );
    push_event(conn, plan_id, None, to, actor, detail);
    Ok(())
}

fn runforge_config(conn: &rusqlite::Connection) -> Value {
    let get = |key: &str, env: &str| {
        std::env::var(env)
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| db::get_setting(conn, key))
            .unwrap_or_default()
    };
    let base_url = get("runforge_base_url", "FORGECTM_RUNFORGE_URL");
    let project_id = get("runforge_project_id", "FORGECTM_RUNFORGE_PROJECT_ID");
    let template_id = get("runforge_template_id", "FORGECTM_RUNFORGE_TEMPLATE_ID");
    let token_ref = get("runforge_token_ref", "FORGECTM_RUNFORGE_TOKEN_REF");
    json!({
        "base_url": base_url, "project_id": project_id, "template_id": template_id,
        "token_ref": token_ref,
        "configured": !base_url.is_empty() && !project_id.is_empty() && !template_id.is_empty(),
        "routes_used": ["POST /api/projects/{pid}/templates/{tid}/run", "GET /api/runs/{id}"],
        "auth": "Bearer token resolved from token_ref (env:NAME / file:/path), never stored",
        "tested": "simulated_fixture_tested against scripts/fake_runforge.py; NOT tested against a real RunForge yet",
    })
}

fn resolve_token_ref(token_ref: &str) -> Result<String, String> {
    if token_ref.is_empty() {
        return Ok(String::new());
    }
    if let Some(name) = token_ref.strip_prefix("env:") {
        std::env::var(name).map_err(|_| format!("runforge token env var {name} not set"))
    } else if let Some(path) = token_ref.strip_prefix("file:") {
        std::fs::read_to_string(path)
            .map(|t| t.trim().to_string())
            .map_err(|e| format!("cannot read runforge token file: {e}"))
    } else {
        Err("runforge_token_ref must be env:NAME or file:/path (never a plaintext token)".into())
    }
}

/// Minimal HTTP/1.1 JSON client for RunForge (http only; https is a
/// loud unsupported — terminate TLS at a local proxy, documented).
async fn runforge_http(
    cfg: &Value,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, Value), String> {
    let base = cfg["base_url"].as_str().unwrap_or("").trim_end_matches('/');
    let rest = base.strip_prefix("http://").ok_or_else(|| {
        "runforge_base_url must be http:// in M4 (https client not built; \
             use a TLS-terminating local proxy) — loud failure, no silent downgrade"
            .to_string()
    })?;
    let (hostport, _base_path) = match rest.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{p}")),
        None => (rest.to_string(), String::new()),
    };
    let token = resolve_token_ref(cfg["token_ref"].as_str().unwrap_or(""))?;
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    if !token.is_empty() {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&payload);
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        tokio::net::TcpStream::connect(&hostport),
    )
    .await
    .map_err(|_| format!("runforge connect timeout to {hostport}"))?
    .map_err(|e| format!("runforge unreachable at {hostport}: {e}"))?;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = stream;
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("runforge write failed: {e}"))?;
    let mut raw = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        stream.read_to_end(&mut raw),
    )
    .await
    .map_err(|_| "runforge read timeout".to_string())?
    .map_err(|e| format!("runforge read failed: {e}"))?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body_text) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "runforge response malformed (no header terminator)".to_string())?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let decoded = if head.to_lowercase().contains("transfer-encoding: chunked") {
        let mut out = String::new();
        let mut rest = body_text;
        loop {
            let Some((size_line, after)) = rest.split_once("\r\n") else {
                break;
            };
            let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else {
                break;
            };
            if size == 0 || after.len() < size {
                break;
            }
            out.push_str(&after[..size]);
            rest = &after[size..];
            rest = rest.strip_prefix("\r\n").unwrap_or(rest);
        }
        out
    } else {
        body_text.to_string()
    };
    let parsed: Value = serde_json::from_str(&decoded)
        .unwrap_or_else(|_| json!({"raw": render::redact_config(&decoded)}));
    Ok((status, parsed))
}

// ---------- ForgeWitness adapter (thin, optional, fail-closed) ----------
// Attach a check pack to a push plan; pre-check gates submit,
// post-check gates complete (E1). No pack = built-in gates only,
// labelled. Adapter down/timeout = UNKNOWN, gate closed, no silent
// fallback. Evidence by reference only. No auto-rollback/ticket.

fn witness_config(conn: &rusqlite::Connection) -> Value {
    let get = |key: &str, env: &str| {
        std::env::var(env)
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| db::get_setting(conn, key))
            .unwrap_or_default()
    };
    let base_url = get("forgewitness_base_url", "FORGECTM_FORGEWITNESS_URL");
    let token_ref = get("forgewitness_token_ref", "FORGECTM_FORGEWITNESS_TOKEN_REF");
    let timeout_secs: i64 = std::env::var("FORGECTM_FORGEWITNESS_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .or_else(|| {
            db::get_setting(conn, "forgewitness_timeout_secs")
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(10)
        .clamp(1, 60);
    json!({
        "base_url": base_url, "token_ref": token_ref,
        "timeout_secs": timeout_secs,
        "configured": !base_url.is_empty() && !token_ref.is_empty(),
        "contract": witness::CONTRACT,
        "auth": "Bearer service token resolved from env:NAME reference only, never stored/logged",
        "tested": "mock/fixture-tested against scripts/fake_forgewitness.py; NOT tested against a real ForgeWitness/device yet",
    })
}

fn resolve_witness_token(token_ref: &str) -> Result<String, String> {
    witness::validate_token_ref(token_ref)?;
    let name = token_ref.strip_prefix("env:").unwrap_or("");
    std::env::var(name)
        .map_err(|_| format!("forgewitness token env var {name} not set"))
}

/// Minimal HTTP/1.1 JSON client for ForgeWitness (http only, like
/// RunForge; https is a loud unsupported). Errors never carry the
/// token. Any failure is mapped by callers to UNKNOWN/gate-closed.
async fn witness_http(
    cfg: &Value,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, Value), String> {
    let base = cfg["base_url"].as_str().unwrap_or("").trim_end_matches('/');
    witness::validate_base_url(base)?;
    let rest = base
        .strip_prefix("http://")
        .ok_or("forgewitness_base_url must be http://")?;
    let hostport = rest.split('/').next().unwrap_or("").to_string();
    if hostport.is_empty() {
        return Err("forgewitness_base_url has no host".into());
    }
    let token = resolve_witness_token(cfg["token_ref"].as_str().unwrap_or(""))?;
    let timeout = std::time::Duration::from_secs(
        cfg["timeout_secs"].as_i64().unwrap_or(10).clamp(1, 60) as u64,
    );
    let payload = body.map(|b| b.to_string()).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n\r\n{payload}",
        payload.len()
    );
    let stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(&hostport))
        .await
        .map_err(|_| format!("forgewitness connect timeout to {hostport}"))?
        .map_err(|e| format!("forgewitness unreachable at {hostport}: {e}"))?;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = stream;
    tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "forgewitness write timeout".to_string())?
        .map_err(|e| format!("forgewitness write failed: {e}"))?;
    let mut raw = Vec::new();
    tokio::time::timeout(timeout, stream.read_to_end(&mut raw))
        .await
        .map_err(|_| "forgewitness read timeout".to_string())?
        .map_err(|e| format!("forgewitness read failed: {e}"))?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body_text) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "forgewitness response malformed".to_string())?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let decoded = if head.to_lowercase().contains("transfer-encoding: chunked") {
        let mut out = String::new();
        let mut rest = body_text;
        loop {
            let Some((size_line, after)) = rest.split_once("\r\n") else { break };
            let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else { break };
            if size == 0 || after.len() < size {
                break;
            }
            out.push_str(&after[..size]);
            rest = after[size..].strip_prefix("\r\n").unwrap_or(&after[size..]);
        }
        out
    } else {
        body_text.to_string()
    };
    let parsed: Value = serde_json::from_str(&decoded)
        .unwrap_or_else(|_| json!({"raw": render::redact_config(&decoded)}));
    Ok((status, parsed))
}

fn witness_row(conn: &rusqlite::Connection, plan_id: i64) -> Option<Value> {
    db::rows_to_json(
        conn,
        "SELECT * FROM push_plan_witness WHERE plan_id=?1",
        &[&plan_id],
    )
    .into_iter()
    .next()
}

fn witness_attached(row: &Option<Value>) -> bool {
    row.as_ref()
        .map(|r| s(r, "state") == "attached")
        .unwrap_or(false)
}

fn witness_ack_for(row: &Value, stage: &str) -> bool {
    row["warning_ack"][stage]["actor"]
        .as_str()
        .map(|a| !a.is_empty())
        .unwrap_or(false)
}

/// Public witness block for plan detail / GUI. References and
/// verdicts only — no raw evidence, no token.
fn witness_public(conn: &rusqlite::Connection, plan_id: i64) -> Value {
    let cfg = witness_config(conn);
    let row = witness_row(conn, plan_id);
    let Some(r) = row else {
        return json!({
            "attached": false, "state": "none",
            "gate_label": witness::GATE_LABEL_BUILTIN,
            "contract": witness::CONTRACT,
            "config": {"configured": cfg["configured"], "base_url": cfg["base_url"],
                       "tested": cfg["tested"]},
            "note": "no ForgeWitness pack attached: ForgeCTM built-in gates only",
        });
    };
    let attached = s(&r, "state") == "attached";
    let stage_block = |prefix: &str| {
        let checked = r[format!("{prefix}_checked_at")].as_i64();
        json!({
            "run_id": r[format!("{prefix}_run_id")],
            "runs": r[format!("{prefix}_runs")],
            "verdict": r[format!("{prefix}_verdict")],
            "checked_at": checked,
            "fresh": checked.map(|c| witness::is_fresh(
                c, r["freshness_ttl_secs"].as_i64().unwrap_or(3600), db::now())),
            "evidence_ref": r[format!("{prefix}_evidence_ref")],
            "warning_ack": r["warning_ack"][prefix],
            "gate_allowed": witness::gate_allows(
                &s(&r, &format!("{prefix}_verdict")), witness_ack_for(&r, prefix)),
        })
    };
    json!({
        "attached": attached, "state": r["state"],
        "gate_label": if attached { witness::GATE_LABEL_ATTACHED } else { witness::GATE_LABEL_BUILTIN },
        "contract": witness::CONTRACT,
        "pack_id": r["pack_id"], "pack_version": r["pack_version"],
        "pack_hash": r["pack_hash"],
        "intent_snapshot": r["intent"], "intent_hash": r["intent_hash"],
        "device_map": r["device_map"],
        "freshness_ttl_secs": r["freshness_ttl_secs"],
        "pre": stage_block("pre"), "post": stage_block("post"),
        "attached_by": r["attached_by"], "attached_at": r["attached_at"],
        "detached_by": r["detached_by"], "detached_at": r["detached_at"],
        "detach_reason": r["detach_reason"],
        "config": {"configured": cfg["configured"], "base_url": cfg["base_url"],
                   "tested": cfg["tested"]},
        "note": if attached {
            "pre-check gates submit, post-check gates complete; UNKNOWN/adapter-down blocks; evidence by reference only"
        } else {
            "detached: ForgeCTM built-in gates only (explicit audited escape)"
        },
    })
}

fn witness_unavailable(kind: &str, msg: &str) -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error": msg, "kind": kind, "verdict": "UNKNOWN",
                    "gate_allowed": false,
                    "note": "adapter down/timeout/unconfigured = UNKNOWN, gate closed, no silent fallback"})),
    )
        .into_response()
}

async fn witness_get(State(st): State<AppState>, AxPath(id): AxPath<i64>) -> Response {
    let conn = st.db.0.lock().unwrap();
    if push_plan_row(&conn, id).is_none() {
        return err(StatusCode::NOT_FOUND, "push plan not found");
    }
    Json(json!({"plan_id": id, "witness": witness_public(&conn, id)})).into_response()
}

async fn witness_attach(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    if !["admin", "operator", "approver"].contains(&a.role.as_str()) {
        return err(StatusCode::FORBIDDEN, "attach requires operator/approver/admin");
    }
    let pack_id = s(&body, "pack_id");
    if pack_id.is_empty() {
        return err(StatusCode::BAD_REQUEST, "pack_id required");
    }
    let intent = body.get("intent").cloned().unwrap_or_else(|| json!({}));
    let intent_hash = match witness::intent_hash(&intent) {
        Ok(h) => h,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    let freshness = body["freshness_ttl_secs"]
        .as_i64()
        .unwrap_or(witness::DEFAULT_FRESHNESS_TTL_SECS)
        .clamp(60, 86400);
    let device_map = body.get("device_map").cloned().unwrap_or_else(|| json!({}));
    let (plan, existing, cfg) = {
        let conn = st.db.0.lock().unwrap();
        let Some(plan) = push_plan_row(&conn, id) else {
            return err(StatusCode::NOT_FOUND, "push plan not found");
        };
        (plan, witness_row(&conn, id), witness_config(&conn))
    };
    let state = s(&plan, "state");
    if !["draft", "simulation", "awaiting_approval", "approved"].contains(&state.as_str()) {
        return err(
            StatusCode::CONFLICT,
            &format!("cannot attach/change pack in plan state {state}"),
        );
    }
    if !cfg["configured"].as_bool().unwrap_or(false) {
        return witness_unavailable(
            "witness_unconfigured",
            "ForgeWitness not configured (base_url + env: token ref); pack not attached",
        );
    }
    // Verify the pack pin against ForgeWitness itself; down = no attach.
    let pack = match witness_http(&cfg, "GET", &format!("/api/packs/{pack_id}"), None).await {
        Ok((200, v)) => v,
        Ok((status, v)) => {
            return witness_unavailable(
                "witness_unavailable",
                &format!("ForgeWitness pack lookup HTTP {status}: {}", v["error"].as_str().unwrap_or("")),
            )
        }
        Err(e) => return witness_unavailable("witness_unavailable", &e),
    };
    let pack_version = pack["version"].as_i64();
    let pack_hash = s(&pack, "hash");
    if pack_hash.is_empty() {
        return witness_unavailable("witness_unavailable", "ForgeWitness pack has no hash");
    }
    if let Some(want) = body["pack_hash"].as_str() {
        if want != pack_hash {
            return err(StatusCode::CONFLICT, "pack_hash mismatch vs ForgeWitness");
        }
    }
    if let Some(want) = body["pack_version"].as_i64() {
        if Some(want) != pack_version {
            return err(StatusCode::CONFLICT, "pack_version mismatch vs ForgeWitness");
        }
    }
    let same_pin = witness_attached(&existing)
        && existing.as_ref().map(|r| {
            s(r, "pack_id") == pack_id
                && s(r, "pack_hash") == pack_hash
                && s(r, "intent_hash") == intent_hash
        }).unwrap_or(false);
    let conn = st.db.0.lock().unwrap();
    // Re-check state under lock (approval may have raced the fetch).
    let plan = push_plan_row(&conn, id).unwrap_or(json!({}));
    let state_now = s(&plan, "state");
    let now = db::now();
    let upsert = |conn: &rusqlite::Connection, clear: bool| {
        let _ = conn.execute(
            "INSERT INTO push_plan_witness(plan_id,state,pack_id,pack_version,pack_hash,
               intent_json,intent_hash,device_map_json,freshness_ttl_secs,gate_label,
               attached_by,attached_at,detached_by,detached_at,detach_reason,updated)
             VALUES(?1,'attached',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'',NULL,'',?11)
             ON CONFLICT(plan_id) DO UPDATE SET state='attached',pack_id=?2,
               pack_version=?3,pack_hash=?4,intent_json=?5,intent_hash=?6,
               device_map_json=?7,freshness_ttl_secs=?8,gate_label=?9,
               attached_by=?10,attached_at=?11,detached_by='',detached_at=NULL,
               detach_reason='',updated=?11",
            rusqlite::params![
                id, pack_id, pack_version, pack_hash, intent.to_string(), intent_hash,
                device_map.to_string(), freshness, witness::GATE_LABEL_ATTACHED,
                a.username, now
            ],
        );
        if clear {
            let _ = conn.execute(
                "UPDATE push_plan_witness SET pre_run_id='',pre_runs_json='[]',pre_verdict='',
                   pre_checked_at=NULL,pre_evidence_ref_json='{}',post_run_id='',
                   post_runs_json='[]',post_verdict='',post_checked_at=NULL,
                   post_evidence_ref_json='{}',warning_ack_json='{}' WHERE plan_id=?1",
                rusqlite::params![id],
            );
        }
    };
    if state_now == "approved" && witness_attached(&existing) && !same_pin {
        // Pack/intent change after approval invalidates the plan.
        upsert(&conn, true);
        push_event(
            &conn, id, None, "witness_pack_changed_after_approval", &a.username,
            &json!({"pack_id": pack_id, "pack_version": pack_version,
                    "pack_hash": pack_hash, "intent_hash": intent_hash,
                    "note": "pack change after approval invalidates plan; create/re-approve a new plan"}),
        );
        let _ = transition_plan(&conn, id, "invalidated", &a.username,
            &json!({"reason": "forgewitness pack changed after approval"}));
        let mut detail = push_plan_detail(&conn, id).unwrap_or(json!({}));
        detail["error"] = json!("pack change after approval: plan invalidated");
        detail["kind"] = json!("witness_pack_changed_after_approval");
        return (StatusCode::CONFLICT, Json(detail)).into_response();
    }
    if !["draft", "simulation", "awaiting_approval", "approved"].contains(&state_now.as_str()) {
        return err(StatusCode::CONFLICT, "plan state changed during attach");
    }
    upsert(&conn, !same_pin);
    push_event(
        &conn, id, None, "witness_attached", &a.username,
        &json!({"pack_id": pack_id, "pack_version": pack_version,
                "pack_hash": pack_hash, "intent_hash": intent_hash,
                "freshness_ttl_secs": freshness, "contract": witness::CONTRACT}),
    );
    Json(push_plan_detail(&conn, id).unwrap_or(json!({}))).into_response()
}

/// Run one stage (pre|post) against ForgeWitness for the plan's
/// targets (or one device). Idempotent per pinned submission.
/// Returns (aggregate verdict, runs). Adapter failure per target
/// maps to UNKNOWN for that target — never a silent pass.
async fn witness_run_stage(
    st: &AppState,
    plan_id: i64,
    stage: &str,
    actor: &str,
    only_device: Option<i64>,
) -> Result<(String, Vec<Value>), Response> {
    let (plan, row, cfg, targets) = {
        let conn = st.db.0.lock().unwrap();
        let Some(plan) = push_plan_row(&conn, plan_id) else {
            return Err(err(StatusCode::NOT_FOUND, "push plan not found"));
        };
        let row = witness_row(&conn, plan_id);
        if !witness_attached(&row) {
            return Err(err(
                StatusCode::CONFLICT,
                "no ForgeWitness pack attached (built-in-gates-only)",
            ));
        }
        let targets: Vec<Value> = push_targets(&conn, plan_id)
            .into_iter()
            .filter(|t| only_device.map(|d| t["device_id"].as_i64() == Some(d)).unwrap_or(true))
            .collect();
        (plan, row.unwrap(), witness_config(&conn), targets)
    };
    let _ = &plan;
    if !cfg["configured"].as_bool().unwrap_or(false) {
        // Record UNKNOWN so the gate visibly closes.
        let conn = st.db.0.lock().unwrap();
        let _ = conn.execute(
            &format!(
                "UPDATE push_plan_witness SET {stage}_verdict='UNKNOWN', {stage}_checked_at=?1, updated=?1 WHERE plan_id=?2"
            ),
            rusqlite::params![db::now(), plan_id],
        );
        push_event(&conn, plan_id, None, &format!("witness_{stage}_unknown"), actor,
            &json!({"reason": "forgewitness unconfigured", "verdict": "UNKNOWN"}));
        return Ok(("UNKNOWN".into(), vec![]));
    }
    let base_url = cfg["base_url"].as_str().unwrap_or("").to_string();
    let mut runs = vec![];
    let mut verdicts = vec![];
    for t in &targets {
        let device_id = t["device_id"].as_i64().unwrap_or(0);
        let device_name = s(t, "device_name");
        let exec_id = if stage == "post" { s(t, "runforge_execution_id") } else { String::new() };
        let idem = witness::idempotency_key(
            plan_id, stage, &device_name, &s(&row, "pack_hash"),
            &s(&row, "intent_hash"), &exec_id,
        );
        let mapped = row["device_map"]
            .get(device_id.to_string())
            .or_else(|| row["device_map"].get(&device_name))
            .and_then(|v| v.as_str())
            .map(|v| v.to_string());
        let mut body = json!({
            "pack_id": row["pack_id"], "pack_version": row["pack_version"],
            "pack_hash": row["pack_hash"], "stage": stage,
            "correlation": format!("push_plan:{plan_id}"),
            "intent_snapshot": row["intent"],
            "idempotency_key": idem,
        });
        if stage == "post" && !s(&row, "pre_run_id").is_empty() {
            body["pre_run_id"] = json!(s(&row, "pre_run_id"));
        }
        let (path, mut body) = match &mapped {
            Some(wid) => {
                body["device_id"] = json!(wid);
                body["wait"] = json!(true);
                ("/api/collection-runs".to_string(), body)
            }
            None => {
                body["device"] = json!(device_name);
                ("/api/check-runs".to_string(), body)
            }
        };
        let _ = &mut body;
        let (verdict, run_doc, error) = match witness_http(&cfg, "POST", &path, Some(&body)).await {
            Ok((status, v)) if (200..300).contains(&(status as i32)) => {
                let overall = v["overall"].as_str().unwrap_or("UNKNOWN").to_string();
                let run_status = v["status"].as_str().unwrap_or("").to_string();
                if run_status != "COMPLETED" {
                    ("UNKNOWN".to_string(), v, format!("run status {run_status}"))
                } else {
                    // Evaluate gate on ForgeWitness (adapter, no ack).
                    let action = if stage == "pre" { "submit" } else { "complete" };
                    let gate_path = format!("/api/check-runs/{}/gate", v["id"].as_str().unwrap_or(""));
                    match witness_http(&cfg, "POST", &gate_path,
                                       Some(&json!({"action": action, "ack": false}))).await {
                        Ok((200, g)) => {
                            let g_overall = g["overall"].as_str().unwrap_or("UNKNOWN");
                            if g_overall != overall {
                                ("UNKNOWN".to_string(), v,
                                 format!("gate overall {g_overall} != run overall {overall}"))
                            } else {
                                (overall, v, String::new())
                            }
                        }
                        Ok((gs, _)) => ("UNKNOWN".to_string(), v, format!("gate HTTP {gs}")),
                        Err(e) => ("UNKNOWN".to_string(), v, e),
                    }
                }
            }
            Ok((status, v)) => (
                "UNKNOWN".to_string(),
                json!({}),
                format!("forgewitness HTTP {status}: {}", v["error"].as_str().unwrap_or("")),
            ),
            Err(e) => ("UNKNOWN".to_string(), json!({}), e),
        };
        verdicts.push(verdict.clone());
        runs.push(json!({
            "device_id": device_id, "device_name": device_name,
            "run_id": run_doc["id"], "verdict": verdict,
            "idempotent_replay": run_doc["idempotent_replay"],
            "evidence_ref": if run_doc["id"].is_string() {
                witness::evidence_ref(&base_url, &run_doc)
            } else { json!(null) },
            "error": error,
        }));
    }
    let aggregate = witness::aggregate_verdict(&verdicts);
    // Merge with stored runs for other devices (poll is per-target).
    let conn = st.db.0.lock().unwrap();
    let cur = witness_row(&conn, plan_id).unwrap_or(json!({}));
    let mut merged: Vec<Value> = cur[format!("{stage}_runs")]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|r| !runs.iter().any(|n| n["device_id"] == r["device_id"]))
        .collect();
    merged.extend(runs.iter().cloned());
    let all_verdicts: Vec<String> = merged
        .iter()
        .map(|r| r["verdict"].as_str().unwrap_or("UNKNOWN").to_string())
        .collect();
    let aggregate_all = if only_device.is_some() {
        witness::aggregate_verdict(&all_verdicts)
    } else {
        aggregate.clone()
    };
    let first_run = merged
        .first()
        .and_then(|r| r["run_id"].as_str())
        .unwrap_or("")
        .to_string();
    let first_ref = merged
        .first()
        .map(|r| r["evidence_ref"].clone())
        .unwrap_or_else(|| json!({}));
    let now = db::now();
    let _ = conn.execute(
        &format!(
            "UPDATE push_plan_witness SET {stage}_run_id=?1, {stage}_runs_json=?2,
               {stage}_verdict=?3, {stage}_checked_at=?4, {stage}_evidence_ref_json=?5,
               updated=?4 WHERE plan_id=?6"
        ),
        rusqlite::params![
            first_run, Value::Array(merged).to_string(), aggregate_all, now,
            first_ref.to_string(), plan_id
        ],
    );
    push_event(
        &conn, plan_id, only_device, &format!("witness_{stage}_check"), actor,
        &json!({"verdict": aggregate_all, "runs": runs.iter().map(|r| json!({
                    "device_name": r["device_name"], "run_id": r["run_id"],
                    "verdict": r["verdict"], "error": r["error"]})).collect::<Vec<_>>(),
                "evidence_ref_only": true}),
    );
    Ok((aggregate_all, runs))
}

async fn witness_check_ep(
    st: AppState,
    a: Actor,
    id: i64,
    stage: &'static str,
    body: Value,
) -> Response {
    if !["admin", "operator", "approver"].contains(&a.role.as_str()) {
        return err(StatusCode::FORBIDDEN, "witness check requires operator/approver/admin");
    }
    let (plan, row) = {
        let conn = st.db.0.lock().unwrap();
        let Some(plan) = push_plan_row(&conn, id) else {
            return err(StatusCode::NOT_FOUND, "push plan not found");
        };
        (plan, witness_row(&conn, id))
    };
    if !witness_attached(&row) {
        return err(StatusCode::CONFLICT, "no ForgeWitness pack attached (built-in-gates-only)");
    }
    let state = s(&plan, "state");
    let ok_states: &[&str] = if stage == "pre" {
        &["draft", "simulation", "awaiting_approval", "approved"]
    } else {
        &["approved", "submitted", "executing", "verifying", "verification_required"]
    };
    if !ok_states.contains(&state.as_str()) {
        return err(
            StatusCode::CONFLICT,
            &format!("{stage}-check not allowed in plan state {state}"),
        );
    }
    let want_ack = body["ack_warnings"].as_bool().unwrap_or(false);
    if want_ack {
        // Pre-validate ack authority (verdict checked after the run).
        let sod = {
            let conn = st.db.0.lock().unwrap();
            setting_i64(&conn, "push_sod_required", 1) == 1
        };
        if let Err(e) = witness::ack_decision(
            &a.username, &a.role, &s(&plan, "created_by"), sod,
            "PASS_WITH_WARNINGS", body["ack_reason"].as_str().unwrap_or(""),
        ) {
            return err(StatusCode::FORBIDDEN, &e);
        }
    }
    let (verdict, _runs) = match witness_run_stage(&st, id, stage, &a.username, None).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    if want_ack && verdict == "PASS_WITH_WARNINGS" {
        if let Err(e) = record_witness_ack(&st, id, stage, &a, body["ack_reason"].as_str().unwrap_or("")) {
            return e;
        }
    }
    let conn = st.db.0.lock().unwrap();
    let row = witness_row(&conn, id).unwrap_or(json!({}));
    let ack = witness_ack_for(&row, stage);
    let mut detail = push_plan_detail(&conn, id).unwrap_or(json!({}));
    detail["witness_check"] = json!({
        "stage": stage, "verdict": verdict, "ack": ack,
        "gate_allowed": witness::gate_allows(&verdict, ack),
        "requires_ack": verdict == "PASS_WITH_WARNINGS" && !ack,
        "rollback_offered": stage == "post" && !witness::gate_allows(&verdict, ack),
        "auto_rollback": false,
    });
    Json(detail).into_response()
}

fn record_witness_ack(
    st: &AppState,
    plan_id: i64,
    stage: &str,
    a: &Actor,
    reason: &str,
) -> Result<(), Response> {
    let conn = st.db.0.lock().unwrap();
    let plan = push_plan_row(&conn, plan_id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "push plan not found"))?;
    let row = witness_row(&conn, plan_id)
        .ok_or_else(|| err(StatusCode::CONFLICT, "no ForgeWitness pack attached"))?;
    let verdict = s(&row, &format!("{stage}_verdict"));
    let sod = setting_i64(&conn, "push_sod_required", 1) == 1;
    witness::ack_decision(&a.username, &a.role, &s(&plan, "created_by"), sod, &verdict, reason)
        .map_err(|e| err(StatusCode::FORBIDDEN, &e))?;
    let mut ack = row["warning_ack"].clone();
    if !ack.is_object() {
        ack = json!({});
    }
    ack[stage] = json!({"actor": a.username, "role": a.role, "reason": reason,
                        "verdict": verdict, "at": db::now()});
    let _ = conn.execute(
        "UPDATE push_plan_witness SET warning_ack_json=?1, updated=?2 WHERE plan_id=?3",
        rusqlite::params![ack.to_string(), db::now(), plan_id],
    );
    push_event(&conn, plan_id, None, &format!("witness_{stage}_warning_ack"), &a.username,
        &json!({"reason": reason, "verdict": verdict}));
    Ok(())
}

async fn witness_ack_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    let stage = body["stage"].as_str().unwrap_or("");
    if !["pre", "post"].contains(&stage) {
        return err(StatusCode::BAD_REQUEST, "stage pre|post required");
    }
    match record_witness_ack(&st, id, stage, &a, body["ack_reason"].as_str().unwrap_or("")) {
        Ok(()) => {
            let conn = st.db.0.lock().unwrap();
            Json(push_plan_detail(&conn, id).unwrap_or(json!({}))).into_response()
        }
        Err(e) => e,
    }
}

async fn witness_detach(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    if let Err(e) = witness::detach_decision(
        &a.role,
        body["reason"].as_str().unwrap_or(""),
        body["acknowledge_built_in_gates_only"].as_bool().unwrap_or(false),
    ) {
        return err(StatusCode::FORBIDDEN, &e);
    }
    let conn = st.db.0.lock().unwrap();
    let Some(plan) = push_plan_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "push plan not found");
    };
    let row = witness_row(&conn, id);
    if !witness_attached(&row) {
        return err(StatusCode::CONFLICT, "no ForgeWitness pack attached");
    }
    let state = s(&plan, "state");
    if !["draft", "simulation", "awaiting_approval", "approved", "verification_required"]
        .contains(&state.as_str())
    {
        return err(
            StatusCode::CONFLICT,
            &format!("cannot detach in plan state {state}"),
        );
    }
    let now = db::now();
    let _ = conn.execute(
        "UPDATE push_plan_witness SET state='detached', gate_label=?1,
           detached_by=?2, detached_at=?3, detach_reason=?4, updated=?3
         WHERE plan_id=?5",
        rusqlite::params![
            witness::GATE_LABEL_BUILTIN, a.username, now,
            body["reason"].as_str().unwrap_or(""), id
        ],
    );
    let was_approved = state == "approved";
    if was_approved {
        // Escape requires re-approval under SoD, labelled built-in-only.
        let _ = conn.execute(
            "UPDATE push_plans SET approved_by='', approval_id='', approved_at=NULL,
               simulated_ack=0, updated=?1 WHERE id=?2",
            rusqlite::params![now, id],
        );
        let _ = conn.execute(
            "UPDATE push_plan_targets SET state='pending', updated=?1
             WHERE plan_id=?2 AND state='approved'",
            rusqlite::params![now, id],
        );
    }
    push_event(
        &conn, id, None, "witness_detached", &a.username,
        &json!({"reason": body["reason"], "gate_label": witness::GATE_LABEL_BUILTIN,
                "reapproval_required": was_approved,
                "note": "explicit escape: built-in gates only from here"}),
    );
    if was_approved {
        if let Err(e) = transition_plan(&conn, id, "awaiting_approval", &a.username,
            &json!({"reason": "witness detach escape; re-approval required",
                    "gate_label": witness::GATE_LABEL_BUILTIN}))
        {
            return e;
        }
    }
    let mut detail = push_plan_detail(&conn, id).unwrap_or(json!({}));
    detail["detach"] = json!({"gate_label": witness::GATE_LABEL_BUILTIN,
                              "reapproval_required": was_approved});
    Json(detail).into_response()
}

/// Submit gate: attached pack requires a fresh PASS (or PWW with
/// recorded ack) pre-check, re-verified live against ForgeWitness.
/// Down/timeout/stale/mismatch = UNKNOWN, submit refused, plan
/// stays approved. No attachment = built-in gates only.
async fn witness_submit_gate(
    st: &AppState,
    plan_id: i64,
    actor: &str,
) -> Result<Value, Response> {
    let (row, cfg) = {
        let conn = st.db.0.lock().unwrap();
        (witness_row(&conn, plan_id), witness_config(&conn))
    };
    if !witness_attached(&row) {
        return Ok(json!({"gate_label": witness::GATE_LABEL_BUILTIN, "allowed": true}));
    }
    let row = row.unwrap();
    let verdict = s(&row, "pre_verdict");
    let ack = witness_ack_for(&row, "pre");
    let checked = row["pre_checked_at"].as_i64().unwrap_or(0);
    let ttl = row["freshness_ttl_secs"].as_i64().unwrap_or(3600);
    let block = |st: &AppState, kind: &str, msg: String, verdict: &str| -> Response {
        let conn = st.db.0.lock().unwrap();
        push_event(&conn, plan_id, None, "witness_pre_gate_blocked", actor,
            &json!({"kind": kind, "verdict": verdict, "error": msg}));
        (
            StatusCode::CONFLICT,
            Json(json!({"error": msg, "kind": kind, "verdict": verdict,
                        "gate_allowed": false, "state": "approved-not-submitted",
                        "gate_label": witness::GATE_LABEL_ATTACHED,
                        "note": "no silent fallback to built-in-only verification; detach + re-approval is the explicit escape"})),
        )
            .into_response()
    };
    if verdict.is_empty() || s(&row, "pre_run_id").is_empty() {
        return Err(block(st, "witness_pre_check_missing",
            "ForgeWitness pre-check required before submit".into(), "UNKNOWN"));
    }
    if !witness::is_fresh(checked, ttl, db::now()) {
        return Err(block(st, "witness_pre_check_stale",
            format!("ForgeWitness pre-check stale (checked_at {checked}, ttl {ttl}s); re-run pre-check"),
            "UNKNOWN"));
    }
    if !witness::gate_allows(&verdict, ack) {
        return Err(block(st, "witness_gate_closed",
            format!("ForgeWitness pre-check {verdict}: submit refused{}", 
                    if verdict == "PASS_WITH_WARNINGS" { " (audited ack required)" } else { "" }),
            &verdict));
    }
    // Live re-verify each pre run gate; adapter down blocks submit.
    if !cfg["configured"].as_bool().unwrap_or(false) {
        return Err(block(st, "witness_unavailable",
            "ForgeWitness unconfigured at submit: UNKNOWN, gate closed".into(), "UNKNOWN"));
    }
    let runs = row["pre_runs"].as_array().cloned().unwrap_or_default();
    for r in &runs {
        let run_id = r["run_id"].as_str().unwrap_or("");
        if run_id.is_empty() {
            return Err(block(st, "witness_gate_closed",
                "pre-check run missing for a target: UNKNOWN".into(), "UNKNOWN"));
        }
        match witness_http(&cfg, "POST", &format!("/api/check-runs/{run_id}/gate"),
                           Some(&json!({"action": "submit", "ack": false}))).await {
            Ok((200, g)) => {
                let g_overall = g["overall"].as_str().unwrap_or("UNKNOWN");
                if g_overall != r["verdict"].as_str().unwrap_or("") {
                    return Err(block(st, "witness_gate_closed",
                        format!("ForgeWitness gate verdict changed ({g_overall}): UNKNOWN, submit refused"),
                        "UNKNOWN"));
                }
            }
            Ok((status, _)) => {
                return Err(block(st, "witness_unavailable",
                    format!("ForgeWitness gate HTTP {status} at submit: UNKNOWN, gate closed"),
                    "UNKNOWN"))
            }
            Err(e) => {
                return Err(block(st, "witness_unavailable",
                    format!("{e}: UNKNOWN, gate closed"), "UNKNOWN"))
            }
        }
    }
    let conn = st.db.0.lock().unwrap();
    push_event(&conn, plan_id, None, "witness_pre_gate_open", actor,
        &json!({"verdict": verdict, "ack": ack, "pre_run_id": row["pre_run_id"]}));
    Ok(json!({"gate_label": witness::GATE_LABEL_ATTACHED, "allowed": true,
              "verdict": verdict, "ack": ack}))
}

struct PlanTargetInput {
    device: Value,
    artifact_text: String,
    secret_material: bool,
    source: Value,
    intended_hash: String,
}

/// Create a push plan: pin inputs, encrypt artifacts, build manifests.
/// Used by API create + rollback creation. Caller holds no lock across
/// await (this is sync DB work only).
fn create_push_plan_inner(
    st: &AppState,
    conn: &rusqlite::Connection,
    actor: &str,
    name: &str,
    source_type: &str,
    kind: &str,
    inputs: Vec<PlanTargetInput>,
    wave_size: i64,
    explicit_waves: Option<Vec<i64>>,
    abort_count: i64,
    abort_percent: i64,
    auto_rollback: bool,
    ttl_secs: i64,
    parent_plan_id: Option<i64>,
) -> Result<i64, Response> {
    let key = backup_key_or_503(st)?;
    if inputs.is_empty() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "plan needs at least one target",
        ));
    }
    let now = db::now();
    let expires_at = now + ttl_secs.clamp(1, 30 * 86400);
    let _ = conn.execute(
        "INSERT INTO push_plans(name,source_type,kind,state,wave_size,abort_threshold_count,
           abort_threshold_percent,auto_rollback,parent_plan_id,created_by,expires_at,created,updated)
         VALUES(?1,?2,?3,'draft',?4,?5,?6,?7,?8,?9,?10,?11,?11)",
        rusqlite::params![name, source_type, kind, wave_size, abort_count, abort_percent,
            auto_rollback as i64, parent_plan_id, actor, expires_at, now],
    );
    let plan_id = conn.last_insert_rowid();
    let waves = explicit_waves.unwrap_or_else(|| push::assign_waves(inputs.len(), wave_size));
    let mut manifest_hashes = vec![];
    for (i, input) in inputs.iter().enumerate() {
        let device = &input.device;
        let device_id = device["id"].as_i64().unwrap_or(0);
        let fam = normalize::family_for(&s(device, "vendor"), &s(device, "os_family"));
        let backup = latest_backup(conn, device_id);
        let (pre_backup_id, pre_backup_hash) = match &backup {
            Some(b) => (b["id"].as_i64(), s(b, "blob_hash")),
            None => (None, String::new()),
        };
        if let Some(bid) = pre_backup_id {
            // pinned backups are never retention-pruned (M2 guard)
            let _ = conn.execute(
                "UPDATE backups SET pinned=1 WHERE id=?1",
                rusqlite::params![bid],
            );
        }
        let artifact_hash = render::sha256_hex(&input.artifact_text);
        let cipher = key.encrypt_artifact(input.artifact_text.as_bytes(), artifact_hash.as_bytes());
        let _ = conn.execute(
            "INSERT INTO push_artifacts(plan_id,device_id,kind,hash,size,nonce,ciphertext,
               wrapped_dek_nonce,wrapped_dek,secret_material,expires_at,shredded,created)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,0,?12)",
            rusqlite::params![
                plan_id,
                device_id,
                kind,
                artifact_hash,
                input.artifact_text.len() as i64,
                cipher.nonce,
                cipher.ciphertext,
                cipher.wrapped_dek_nonce,
                cipher.wrapped_dek,
                input.secret_material as i64,
                expires_at,
                now
            ],
        );
        let artifact_id = conn.last_insert_rowid();
        let (rollback_method, rollback_supported) = push::rollback_method(fam);
        let mut manifest = json!({
            "schema_version": push::MANIFEST_SCHEMA,
            "plan_id": plan_id, "plan_name": name, "kind": kind,
            "wave": waves[i],
            "target": {
                "device_id": device_id, "device_name": s(device, "name"),
                "vendor": s(device, "vendor"), "os_family": s(device, "os_family"),
                "mgmt_ip": s(device, "mgmt_ip"), "site": s(device, "site"),
                "role": s(device, "role"),
                "sot_revision": device["updated"],
                "sot_source": s(device, "source"),
            },
            "source": input.source,
            "artifact": {
                "ref": format!("forgectm://push-artifacts/{artifact_id}"),
                "hash": artifact_hash, "size": input.artifact_text.len(),
                "expires_at": expires_at,
                "secret_material": input.secret_material,
                "contains_resolved_secrets": input.secret_material,
                "secret_resolution": if input.secret_material {
                    "artifact contains raw backup (secret material); executor must not log/store inputs"
                } else {
                    "secret refs only; executor resolves vault refs at apply time"
                },
            },
            "preconditions": {
                "pre_push_backup_id": pre_backup_id,
                "pre_push_backup_hash": pre_backup_hash,
                "device_config_hash_must_equal": pre_backup_hash,
            },
            "execution": {
                "method": push::execution_method(fam, kind),
                "capability_label": push::CAPABILITY_LABEL,
                "simulated_capability_acknowledged": false,
            },
            "rollback": {
                "method": rollback_method, "supported": rollback_supported,
                "capability_label": push::CAPABILITY_LABEL,
                "backup_hash": pre_backup_hash,
            },
            "post_check": {
                "collect": true,
                "verify": if kind == "rollback" { "config_hash_equals_backup" }
                          else if source_type == "remediation" { "compliance_no_fail" }
                          else { "drift_pass" },
            },
            "approval_id": "", "approved_by": "",
        });
        let mh = push::manifest_hash(&manifest);
        manifest["manifest_hash"] = json!(mh);
        manifest_hashes.push(mh.clone());
        let _ = conn.execute(
            "INSERT INTO push_plan_targets(plan_id,device_id,wave,state,artifact_id,manifest_json,
               manifest_hash,pre_backup_id,pre_backup_hash,intended_hash,created,updated)
             VALUES(?1,?2,?3,'pending',?4,?5,?6,?7,?8,?9,?10,?10)",
            rusqlite::params![
                plan_id,
                device_id,
                waves[i],
                artifact_id,
                manifest.to_string(),
                mh,
                pre_backup_id,
                pre_backup_hash,
                input.intended_hash,
                now
            ],
        );
    }
    let ph = push::plan_hash(name, source_type, &manifest_hashes);
    let _ = conn.execute(
        "UPDATE push_plans SET plan_hash=?1, updated=?2 WHERE id=?3",
        rusqlite::params![ph, now, plan_id],
    );
    push_event(
        conn,
        plan_id,
        None,
        "created",
        actor,
        &json!({"name": name, "source_type": source_type, "kind": kind,
                "targets": inputs.len(), "plan_hash": ph, "expires_at": expires_at,
                "capability_label": push::CAPABILITY_LABEL}),
    );
    Ok(plan_id)
}

async fn create_push_plan_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let source_type = s(&body, "source_type");
    let name = {
        let n = s(&body, "name");
        if n.is_empty() {
            format!("push-plan-{}", db::now())
        } else {
            n
        }
    };
    let conn = st.db.0.lock().unwrap();
    sweep_expired_artifacts(&conn, &a.username);
    let mut inputs: Vec<PlanTargetInput> = vec![];
    let mut explicit_waves: Vec<i64> = vec![];
    if source_type == "render" {
        let targets = body["targets"].as_array().cloned().unwrap_or_default();
        if targets.is_empty() {
            return err(StatusCode::BAD_REQUEST,
                "render source needs targets:[{device_id,render_id}] (stored M1 renders pin template+vars)");
        }
        for t in &targets {
            let (Some(device_id), Some(render_id)) =
                (t["device_id"].as_i64(), t["render_id"].as_i64())
            else {
                return err(
                    StatusCode::BAD_REQUEST,
                    "each target needs device_id and render_id",
                );
            };
            let Some(device) = device_row(&conn, device_id) else {
                return err(StatusCode::NOT_FOUND, "device not found");
            };
            let render =
                db::rows_to_json(&conn, "SELECT * FROM renders WHERE id=?1", &[&render_id])
                    .into_iter()
                    .next();
            let Some(render) = render else {
                return err(StatusCode::NOT_FOUND, "render not found");
            };
            if render["device_id"].as_i64() != Some(device_id) {
                return err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "render was not rendered for this device; refusing mismatched pin",
                );
            }
            if latest_backup(&conn, device_id).is_none() {
                return err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "no pre-push backup for device; collect first (M2) — plan must pin backup hash",
                );
            }
            explicit_waves.push(t["wave"].as_i64().unwrap_or(0));
            inputs.push(PlanTargetInput {
                device,
                artifact_text: s(&render, "redacted_text"),
                secret_material: false,
                source: json!({
                    "type": "render", "render_id": render_id,
                    "template_id": render["template_id"],
                    "template_version": render["template_version"],
                    "variable_snapshot": render["variable_snapshot"],
                    "secret_refs": render["secret_refs"],
                }),
                intended_hash: s(&render, "hash"),
            });
        }
    } else if source_type == "remediation" {
        let ids = body["remediation_plan_ids"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if ids.is_empty() {
            return err(
                StatusCode::BAD_REQUEST,
                "remediation source needs remediation_plan_ids:[...]",
            );
        }
        for idv in &ids {
            let Some(rid) = idv.as_i64() else { continue };
            let Some(plan) = plan_row(&conn, rid) else {
                return err(StatusCode::NOT_FOUND, "remediation plan not found");
            };
            let device_id = plan["device_id"].as_i64().unwrap_or(0);
            let Some(device) = device_row(&conn, device_id) else {
                return err(StatusCode::NOT_FOUND, "device not found");
            };
            if latest_backup(&conn, device_id).is_none() {
                return err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "no pre-push backup for device; collect first (M2)",
                );
            }
            // Only round-trip-safe generated lines become artifact lines;
            // guidance items are excluded and noted in the manifest.
            let mut lines = vec![
                "! ForgeCTM remediation artifact (M4) — round-trip-safe lines only".to_string(),
            ];
            let mut guidance = 0;
            let mut rule_ids = vec![];
            for item in plan["items"].as_array().cloned().unwrap_or_default() {
                match item["action"].as_str().unwrap_or("") {
                    "add" | "replace" => {
                        let line = s(&item, "line");
                        if compliance::round_trip_safe(&line) {
                            lines.push(format!("+ {line}"));
                        } else {
                            guidance += 1;
                        }
                    }
                    "remove" => {
                        let line = s(&item, "line");
                        if compliance::round_trip_safe(&line) {
                            lines.push(format!("- {line}"));
                        } else {
                            guidance += 1;
                        }
                    }
                    _ => guidance += 1,
                }
                if let Some(r) = item["rule_id"].as_i64() {
                    rule_ids.push(r);
                }
            }
            if lines.len() == 1 {
                return err(StatusCode::UNPROCESSABLE_ENTITY,
                    "remediation plan has no round-trip-safe executable lines (guidance only); refusing empty push artifact");
            }
            rule_ids.sort();
            rule_ids.dedup();
            explicit_waves.push(0);
            inputs.push(PlanTargetInput {
                device,
                artifact_text: lines.join("\n") + "\n",
                secret_material: false,
                source: json!({
                    "type": "remediation", "remediation_plan_id": rid,
                    "remediation_plan_hash": plan["hash"],
                    "rule_ids": rule_ids,
                    "rule_versions": plan["inputs"]["rule_versions"],
                    "guidance_items_excluded": guidance,
                    "secret_refs": [],
                }),
                intended_hash: s(&plan, "hash"),
            });
        }
    } else {
        return err(
            StatusCode::BAD_REQUEST,
            "source_type must be render|remediation",
        );
    }
    let waves = if explicit_waves.iter().all(|w| *w > 0) {
        Some(explicit_waves)
    } else {
        None
    };
    let ttl = body["artifact_ttl_secs"]
        .as_i64()
        .unwrap_or_else(|| setting_i64(&conn, "push_artifact_ttl_secs", 86400));
    match create_push_plan_inner(
        &st,
        &conn,
        &a.username,
        &name,
        &source_type,
        "push",
        inputs,
        body["wave_size"].as_i64().unwrap_or(1),
        waves,
        body["abort_threshold_count"].as_i64().unwrap_or(0),
        body["abort_threshold_percent"].as_i64().unwrap_or(0),
        body["auto_rollback"].as_bool().unwrap_or(false),
        ttl,
        None,
    ) {
        Ok(plan_id) => {
            let detail = push_plan_detail(&conn, plan_id).unwrap_or(json!({}));
            (StatusCode::CREATED, Json(detail)).into_response()
        }
        Err(e) => e,
    }
}

async fn list_push_plans(
    State(st): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    sweep_expired_artifacts(&conn, "system");
    let rows = match q.get("state") {
        Some(state) => db::rows_to_json(
            &conn,
            "SELECT * FROM push_plans WHERE state=?1 ORDER BY id DESC LIMIT 100",
            &[state],
        ),
        None => db::rows_to_json(
            &conn,
            "SELECT * FROM push_plans ORDER BY id DESC LIMIT 100",
            &[],
        ),
    };
    Json(
        json!({"plans": rows, "capability_label": push::CAPABILITY_LABEL,
        "note": "ForgeCTM never pushes directly; RunForge is the only executor"}),
    )
    .into_response()
}

async fn get_push_plan(State(st): State<AppState>, AxPath(id): AxPath<i64>) -> Response {
    let conn = st.db.0.lock().unwrap();
    sweep_expired_artifacts(&conn, "system");
    match push_plan_detail(&conn, id) {
        Some(mut p) => {
            p["runforge"] = runforge_config(&conn);
            p["forgewitness"] = witness_config(&conn);
            Json(p).into_response()
        }
        None => err(StatusCode::NOT_FOUND, "push plan not found"),
    }
}

async fn get_push_manifest(
    State(st): State<AppState>,
    AxPath(id): AxPath<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let targets = push_targets(&conn, id);
    if targets.is_empty() {
        return err(StatusCode::NOT_FOUND, "push plan not found");
    }
    let want = q.get("device_id").and_then(|v| v.parse::<i64>().ok());
    let manifests: Vec<Value> = targets
        .iter()
        .filter(|t| want.is_none() || t["device_id"].as_i64() == want)
        .map(|t| t["manifest"].clone())
        .collect();
    Json(json!({"plan_id": id, "manifests": manifests,
        "schema": "docs/push-manifest.schema.json"}))
    .into_response()
}

async fn simulate_push_plan(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    sweep_expired_artifacts(&conn, &a.username);
    let Some(plan) = push_plan_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "push plan not found");
    };
    if !["draft", "simulation"].contains(&s(&plan, "state").as_str()) {
        return err(
            StatusCode::CONFLICT,
            "simulation only from draft/simulation state",
        );
    }
    let key = match backup_key_or_503(&st) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let mut per_target = vec![];
    let mut issues: Vec<String> = vec![];
    for t in push_targets(&conn, id) {
        let device_id = t["device_id"].as_i64().unwrap_or(0);
        let device = device_row(&conn, device_id).unwrap_or(json!({}));
        let fam = normalize::family_for(&s(&device, "vendor"), &s(&device, "os_family"));
        if fam.is_none() {
            issues.push(format!(
                "{}: vendor UNSUPPORTED, no execution method",
                s(&t, "device_name")
            ));
        }
        if s(&t, "pre_backup_hash").is_empty() {
            issues.push(format!(
                "{}: no pre-push backup pinned",
                s(&t, "device_name")
            ));
        }
        // decrypt artifact (in memory) + latest backup for redacted diff
        let art = db::rows_to_json(
            &conn,
            "SELECT * FROM push_artifacts WHERE id=?1",
            &[&t["artifact_id"].as_i64().unwrap_or(0)],
        )
        .into_iter()
        .next();
        let artifact_text = art.as_ref().and_then(|art| {
            let nonce = hex::decode(art["nonce"].as_str().unwrap_or("")).ok()?;
            let ct = hex::decode(art["ciphertext"].as_str().unwrap_or("")).ok()?;
            let wn = hex::decode(art["wrapped_dek_nonce"].as_str().unwrap_or("")).ok()?;
            let wd = hex::decode(art["wrapped_dek"].as_str().unwrap_or("")).ok()?;
            key.decrypt_artifact(&nonce, &ct, &wn, &wd, s(art, "hash").as_bytes())
                .ok()
                .map(|b| String::from_utf8_lossy(&b).to_string())
        });
        let diff = match (&artifact_text, latest_backup(&conn, device_id)) {
            (Some(text), Some(b)) => match decrypt_backup(&st, &conn, &b) {
                Ok(raw) => {
                    let actual =
                        normalize::normalize(&raw, &s(&device, "vendor"), &s(&device, "os_family"));
                    let intended =
                        normalize::normalize(text, &s(&device, "vendor"), &s(&device, "os_family"));
                    normalize::diff_normalized(&intended, &actual)
                }
                Err(_) => json!({"error": "backup decrypt failed"}),
            },
            _ => json!({"error": "artifact or backup unavailable"}),
        };
        if artifact_text.is_none() {
            issues.push(format!(
                "{}: artifact unavailable/shredded",
                s(&t, "device_name")
            ));
        }
        per_target.push(json!({
            "device_id": device_id, "device_name": t["device_name"], "wave": t["wave"],
            "diff": diff, "rollback_method": t["manifest"]["rollback"]["method"],
            "rollback_supported": t["manifest"]["rollback"]["supported"],
            "capability_label": push::CAPABILITY_LABEL,
        }));
    }
    let simulation = json!({
        "simulated_at": db::now(), "by": a.username, "issues": issues,
        "targets": per_target,
        "note": "dry-run only: no device contact, no RunForge submission",
    });
    let _ = conn.execute(
        "UPDATE push_plans SET simulation_json=?1, updated=?2 WHERE id=?3",
        rusqlite::params![simulation.to_string(), db::now(), id],
    );
    if let Err(e) = transition_plan(
        &conn,
        id,
        "simulation",
        &a.username,
        &json!({"issues": simulation["issues"]}),
    ) {
        return e;
    }
    let mut detail = push_plan_detail(&conn, id).unwrap_or(json!({}));
    detail["simulation"] = simulation;
    Json(detail).into_response()
}

async fn request_approval_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    sweep_expired_artifacts(&conn, &a.username);
    match transition_plan(&conn, id, "awaiting_approval", &a.username, &json!({})) {
        Ok(()) => Json(push_plan_detail(&conn, id).unwrap_or(json!({}))).into_response(),
        Err(e) => e,
    }
}

async fn approve_push_plan(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    // ForgeWitness pin: if a pack is attached, re-verify it live and
    // bind pack id/version/hash + intent snapshot/hash + pre_run_id
    // + freshness into the approval manifests. Adapter down blocks
    // approval (UNKNOWN, no silent fallback). No pack = built-in-only.
    let witness_pin = {
        let (row, cfg, plan_state) = {
            let conn = st.db.0.lock().unwrap();
            let plan = push_plan_row(&conn, id);
            (
                witness_row(&conn, id),
                witness_config(&conn),
                plan.as_ref().map(|p| s(p, "state")).unwrap_or_default(),
            )
        };
        if witness_attached(&row) && plan_state == "awaiting_approval" {
            let row = row.unwrap();
            if !cfg["configured"].as_bool().unwrap_or(false) {
                return witness_unavailable(
                    "witness_unconfigured",
                    "ForgeWitness pack attached but adapter unconfigured: approval blocked (UNKNOWN)",
                );
            }
            match witness_http(&cfg, "GET",
                               &format!("/api/packs/{}", s(&row, "pack_id")), None).await {
                Ok((200, pack)) => {
                    if s(&pack, "hash") != s(&row, "pack_hash")
                        || pack["version"].as_i64() != row["pack_version"].as_i64()
                    {
                        return err(
                            StatusCode::CONFLICT,
                            "ForgeWitness pack changed since attach; re-attach before approval",
                        );
                    }
                }
                Ok((status, _)) => {
                    return witness_unavailable(
                        "witness_unavailable",
                        &format!("ForgeWitness pack lookup HTTP {status}: approval blocked (UNKNOWN)"),
                    )
                }
                Err(e) => {
                    return witness_unavailable(
                        "witness_unavailable",
                        &format!("{e}: approval blocked (UNKNOWN)"),
                    )
                }
            }
            json!({
                "attached": true, "gate_label": witness::GATE_LABEL_ATTACHED,
                "contract": witness::CONTRACT,
                "pack_id": row["pack_id"], "pack_version": row["pack_version"],
                "pack_hash": row["pack_hash"],
                "intent_snapshot": row["intent"], "intent_hash": row["intent_hash"],
                "pre_run_id": row["pre_run_id"], "pre_verdict": row["pre_verdict"],
                "freshness_ttl_secs": row["freshness_ttl_secs"],
            })
        } else if witness_attached(&row) {
            json!({"attached": true, "gate_label": witness::GATE_LABEL_ATTACHED})
        } else {
            json!({"attached": false, "gate_label": witness::GATE_LABEL_BUILTIN})
        }
    };
    let conn = st.db.0.lock().unwrap();
    sweep_expired_artifacts(&conn, &a.username);
    let Some(plan) = push_plan_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "push plan not found");
    };
    if s(&plan, "state") != "awaiting_approval" {
        return err(StatusCode::CONFLICT, "plan is not awaiting approval");
    }
    // Unsupported rollback/execution blocks approval, stated pre-approval.
    for t in push_targets(&conn, id) {
        if t["manifest"]["execution"]["method"].is_null() {
            return err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "a target has no execution method (UNSUPPORTED vendor); approval blocked",
            );
        }
    }
    let sod = setting_i64(&conn, "push_sod_required", 1) == 1;
    if let Err(msg) = push::approve_decision(
        &a.username,
        &a.role,
        &s(&plan, "created_by"),
        sod,
        true,
        body["acknowledge_simulated_capability"]
            .as_bool()
            .unwrap_or(false),
    ) {
        return err(StatusCode::FORBIDDEN, &msg);
    }
    let approval_id = format!(
        "appr-{}",
        &render::sha256_hex(&format!("{}:{}:{}", id, s(&plan, "plan_hash"), db::now()))[..16]
    );
    // Bind approval into every manifest (hash recomputed; plan hash too).
    let mut hashes = vec![];
    for t in push_targets(&conn, id) {
        let mut m = t["manifest"].clone();
        m["approval_id"] = json!(approval_id);
        m["approved_by"] = json!(a.username);
        m["execution"]["simulated_capability_acknowledged"] = json!(true);
        m["witness"] = witness_pin.clone();
        let mh = push::manifest_hash(&m);
        m["manifest_hash"] = json!(mh);
        hashes.push(mh.clone());
        let _ = conn.execute(
            "UPDATE push_plan_targets SET manifest_json=?1, manifest_hash=?2, state='approved', updated=?3 WHERE id=?4",
            rusqlite::params![m.to_string(), mh, db::now(), t["id"].as_i64().unwrap_or(0)],
        );
    }
    let ph = push::plan_hash(&s(&plan, "name"), &s(&plan, "source_type"), &hashes);
    let _ = conn.execute(
        "UPDATE push_plans SET plan_hash=?1, approved_by=?2, approval_id=?3, approved_at=?4, simulated_ack=1, updated=?4 WHERE id=?5",
        rusqlite::params![ph, a.username, approval_id, db::now(), id],
    );
    match transition_plan(
        &conn,
        id,
        "approved",
        &a.username,
        &json!({"approval_id": approval_id, "plan_hash": ph,
                "simulated_capability_acknowledged": true}),
    ) {
        Ok(()) => Json(push_plan_detail(&conn, id).unwrap_or(json!({}))).into_response(),
        Err(e) => e,
    }
}

async fn reject_push_plan(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    if !["admin", "approver"].contains(&a.role.as_str()) {
        return err(
            StatusCode::FORBIDDEN,
            "reject requires approver or admin role",
        );
    }
    let conn = st.db.0.lock().unwrap();
    match transition_plan(&conn, id, "draft", &a.username, &json!({"rejected": true})) {
        Ok(()) => Json(push_plan_detail(&conn, id).unwrap_or(json!({}))).into_response(),
        Err(e) => e,
    }
}

async fn cancel_push_plan(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    match transition_plan(
        &conn,
        id,
        "invalidated",
        &a.username,
        &json!({"cancelled": true}),
    ) {
        Ok(()) => Json(push_plan_detail(&conn, id).unwrap_or(json!({}))).into_response(),
        Err(e) => e,
    }
}

/// Decrypt one target artifact (memory only; sent to RunForge as
/// artifact_b64 — secret refs only for push, raw backup for rollback).
fn artifact_plaintext(
    st: &AppState,
    conn: &rusqlite::Connection,
    artifact_id: i64,
) -> Result<(Vec<u8>, Value), String> {
    let key = st.backup_key.as_ref().map_err(|e| e.clone())?;
    let art = db::rows_to_json(
        conn,
        "SELECT * FROM push_artifacts WHERE id=?1",
        &[&artifact_id],
    )
    .into_iter()
    .next()
    .ok_or("artifact not found")?;
    if art["shredded"].as_i64().unwrap_or(0) == 1 {
        return Err("artifact crypto-shredded/expired".into());
    }
    let dec = |k: &str| {
        hex::decode(art[k].as_str().unwrap_or("")).map_err(|_| "artifact corrupt".to_string())
    };
    let plain = key.decrypt_artifact(
        &dec("nonce")?,
        &dec("ciphertext")?,
        &dec("wrapped_dek_nonce")?,
        &dec("wrapped_dek")?,
        s(&art, "hash").as_bytes(),
    )?;
    if render::sha256_hex(std::str::from_utf8(&plain).unwrap_or("")) != s(&art, "hash") {
        return Err("artifact integrity check failed: hash mismatch".into());
    }
    Ok((plain, art))
}

/// Submit one wave: re-collect each target read-only, verify device
/// config hash == pinned pre-push hash, then RunForge run per target.
async fn submit_wave(
    st: &AppState,
    plan_id: i64,
    wave: i64,
    actor: &str,
) -> Result<Value, Response> {
    let (cfg, targets) = {
        let conn = st.db.0.lock().unwrap();
        sweep_expired_artifacts(&conn, actor);
        let plan = push_plan_row(&conn, plan_id)
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "push plan not found"))?;
        if db::now() >= plan["expires_at"].as_i64().unwrap_or(0) {
            return Err(err(
                StatusCode::CONFLICT,
                "plan expired; artifact crypto-shredded, create a new plan",
            ));
        }
        let cfg = runforge_config(&conn);
        if !cfg["configured"].as_bool().unwrap_or(false) {
            push_event(
                &conn,
                plan_id,
                None,
                "submit_blocked_unconfigured",
                actor,
                &json!({"error": "RunForge not configured; plan stays approved-not-submitted, no fake execution"}),
            );
            return Err((StatusCode::SERVICE_UNAVAILABLE, Json(json!({
                "error": "RunForge not configured (base_url/project_id/template_id); plan stays approved-not-submitted",
                "kind": "runforge_unconfigured", "state": s(&plan, "state"),
            }))).into_response());
        }
        let targets: Vec<Value> = push_targets(&conn, plan_id)
            .into_iter()
            .filter(|t| {
                t["wave"].as_i64() == Some(wave)
                    && ["approved", "pending"].contains(&s(t, "state").as_str())
            })
            .collect();
        (cfg, targets)
    };
    if targets.is_empty() {
        return Ok(json!({"wave": wave, "submitted": 0, "note": "no pending targets in wave"}));
    }
    {
        // Next-wave submits keep the pre gate: attached pack verdict
        // must still allow (freshness/live re-verify at first submit).
        let conn = st.db.0.lock().unwrap();
        let row = witness_row(&conn, plan_id);
        if witness_attached(&row) {
            let row = row.unwrap();
            let verdict = s(&row, "pre_verdict");
            if !witness::gate_allows(&verdict, witness_ack_for(&row, "pre")) {
                push_event(&conn, plan_id, None, "witness_pre_gate_blocked", actor,
                    &json!({"wave": wave, "verdict": verdict}));
                return Err((StatusCode::CONFLICT, Json(json!({
                    "error": format!("ForgeWitness pre-check {verdict}: wave submit refused"),
                    "kind": "witness_gate_closed", "verdict": verdict,
                    "gate_allowed": false,
                }))).into_response());
            }
        }
    }
    let mut submitted = vec![];
    for t in &targets {
        let device_id = t["device_id"].as_i64().unwrap_or(0);
        // Pre-push re-verify: fresh read-only collection, hash must
        // equal pinned pre-push backup hash (out-of-band change check).
        let (code, collect_body) = collect_device(st, device_id, actor, "pre-push-verify").await;
        let current_hash = collect_body["config_hash"]
            .as_str()
            .unwrap_or("")
            .to_string();
        if code != StatusCode::OK || current_hash != s(t, "pre_backup_hash") {
            let conn = st.db.0.lock().unwrap();
            let _ = conn.execute(
                "UPDATE push_plan_targets SET state='invalidated', error=?1, updated=?2 WHERE id=?3",
                rusqlite::params![
                    format!("pre-push device hash mismatch: pinned {} current {} (collect {})",
                        s(t, "pre_backup_hash"), current_hash, code),
                    db::now(), t["id"].as_i64().unwrap_or(0)],
            );
            push_event(
                &conn,
                plan_id,
                Some(device_id),
                "invalidated",
                actor,
                &json!({"reason": "pre-push device config hash != pinned backup hash",
                        "pinned": s(t, "pre_backup_hash"), "current": current_hash}),
            );
            let _ = transition_plan(
                &conn,
                plan_id,
                "invalidated",
                actor,
                &json!({"device_id": device_id, "reason": "pre-push hash mismatch"}),
            );
            return Err((StatusCode::CONFLICT, Json(json!({
                "error": "pre-push device config changed since backup; plan invalidated, no execution",
                "kind": "pre_push_hash_mismatch", "device_id": device_id,
                "pinned": s(t, "pre_backup_hash"), "current": current_hash,
            }))).into_response());
        }
        // Artifact bytes (memory) -> RunForge inputs with manifest.
        let (plain, manifest) = {
            let conn = st.db.0.lock().unwrap();
            match artifact_plaintext(st, &conn, t["artifact_id"].as_i64().unwrap_or(0)) {
                Ok((plain, _)) => (plain, t["manifest"].clone()),
                Err(e) => return Err(err(StatusCode::CONFLICT, &e)),
            }
        };
        let path = format!(
            "/api/projects/{}/templates/{}/run",
            cfg["project_id"].as_str().unwrap_or(""),
            cfg["template_id"].as_str().unwrap_or("")
        );
        let inputs = json!({
            "forgectm_manifest": manifest,
            "artifact_b64": b64_encode(&plain),
            "artifact_hash": manifest["artifact"]["hash"],
        });
        let body = json!({"inputs": inputs,
            "idempotency_key": format!("{}:{}", manifest["manifest_hash"].as_str().unwrap_or(""), device_id)});
        match runforge_http(&cfg, "POST", &path, Some(&body)).await {
            Ok((status, resp)) if (200..300).contains(&(status as i32)) => {
                let run_id = resp["id"]
                    .as_str()
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| resp["id"].to_string());
                let conn = st.db.0.lock().unwrap();
                let _ = conn.execute(
                    "UPDATE push_plan_targets SET state='submitted', runforge_execution_id=?1, updated=?2 WHERE id=?3",
                    rusqlite::params![run_id, db::now(), t["id"].as_i64().unwrap_or(0)],
                );
                let _ = conn.execute(
                    "INSERT INTO executions(plan_id,device_id,wave,runforge_execution_id,state,actor,detail_json,started)
                     VALUES(?1,?2,?3,?4,'submitted',?5,?6,?7)",
                    rusqlite::params![plan_id, device_id, wave, run_id, actor,
                        json!({"manifest_hash": manifest["manifest_hash"]}).to_string(), db::now()],
                );
                push_event(
                    &conn,
                    plan_id,
                    Some(device_id),
                    "submitted",
                    actor,
                    &json!({"wave": wave, "runforge_execution_id": run_id,
                            "manifest_hash": manifest["manifest_hash"]}),
                );
                submitted.push(json!({"device_id": device_id, "runforge_execution_id": run_id}));
            }
            Ok((status, resp)) => {
                let conn = st.db.0.lock().unwrap();
                push_event(
                    &conn,
                    plan_id,
                    Some(device_id),
                    "submit_rejected",
                    actor,
                    &json!({"runforge_status": status,
                            "error": resp["error"].as_str().unwrap_or("rejected"),
                            "kind": resp["kind"]}),
                );
                return Err((
                    StatusCode::BAD_GATEWAY,
                    Json(json!({
                        "error": format!("RunForge rejected submission (HTTP {status}): {}",
                            resp["error"].as_str().unwrap_or("")),
                        "kind": resp["kind"].as_str().unwrap_or("runforge_rejected"),
                        "state": "approved-not-submitted for this target",
                    })),
                )
                    .into_response());
            }
            Err(e) => {
                let conn = st.db.0.lock().unwrap();
                push_event(
                    &conn,
                    plan_id,
                    Some(device_id),
                    "submit_unreachable",
                    actor,
                    &json!({"error": e}),
                );
                return Err((
                    StatusCode::BAD_GATEWAY,
                    Json(json!({
                        "error": e, "kind": "runforge_unreachable",
                        "state": "approved-not-submitted; retry submit",
                    })),
                )
                    .into_response());
            }
        }
    }
    {
        let conn = st.db.0.lock().unwrap();
        let _ = transition_plan(&conn, plan_id, "submitted", actor, &json!({"wave": wave}));
    }
    Ok(json!({"wave": wave, "submitted": submitted.len(), "targets": submitted}))
}

async fn submit_push_plan(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let wave = {
        let conn = st.db.0.lock().unwrap();
        sweep_expired_artifacts(&conn, &a.username);
        let Some(plan) = push_plan_row(&conn, id) else {
            return err(StatusCode::NOT_FOUND, "push plan not found");
        };
        if s(&plan, "state") != "approved" {
            return err(
                StatusCode::CONFLICT,
                &format!(
                    "submit requires approved state, plan is {}",
                    s(&plan, "state")
                ),
            );
        }
        push_targets(&conn, id)
            .iter()
            .filter(|t| ["approved", "pending"].contains(&s(t, "state").as_str()))
            .map(|t| t["wave"].as_i64().unwrap_or(1))
            .min()
            .unwrap_or(1)
    };
    if let Err(e) = witness_submit_gate(&st, id, &a.username).await {
        return e;
    }
    match submit_wave(&st, id, wave, &a.username).await {
        Ok(v) => {
            let conn = st.db.0.lock().unwrap();
            let mut detail = push_plan_detail(&conn, id).unwrap_or(json!({}));
            detail["submit"] = v;
            Json(detail).into_response()
        }
        Err(e) => e,
    }
}

/// Post-check one target: read-only re-collect + verify per manifest.
async fn post_check_target(st: &AppState, _plan: &Value, t: &Value, actor: &str) -> (bool, String) {
    let device_id = t["device_id"].as_i64().unwrap_or(0);
    let (code, body) = collect_device(st, device_id, actor, "post-check").await;
    if code != StatusCode::OK {
        return (false, format!("post-check collection failed ({code})"));
    }
    let verify = t["manifest"]["post_check"]["verify"].as_str().unwrap_or("");
    let conn = st.db.0.lock().unwrap();
    let post_backup_id = body["backup_id"].as_i64();
    let _ = conn.execute(
        "UPDATE push_plan_targets SET post_backup_id=?1, updated=?2 WHERE id=?3",
        rusqlite::params![post_backup_id, db::now(), t["id"].as_i64().unwrap_or(0)],
    );
    match verify {
        "config_hash_equals_backup" => {
            let cur = body["config_hash"].as_str().unwrap_or("");
            // intended_hash pins the ORIGINAL pre-push backup hash;
            // pre_backup_hash on a rollback target is the config
            // before rollback (submit precondition), not the goal.
            (
                cur == s(t, "intended_hash"),
                format!(
                    "collected hash {cur} vs original pre-push {}",
                    s(t, "intended_hash")
                ),
            )
        }
        "compliance_no_fail" => {
            let rule_ids: Vec<i64> = t["manifest"]["source"]["rule_ids"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .filter_map(|v| v.as_i64())
                .collect();
            let fails: Vec<Value> = body["compliance"].as_array().cloned().unwrap_or_default();
            // compliance states are by rule name; re-evaluate for ids
            let device = device_row(&conn, device_id).unwrap_or(json!({}));
            let run = evaluate_device(st, &conn, &device, actor, "post-check", None);
            let bad: Vec<String> = run["results"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .filter(|r| {
                    rule_ids.contains(&r["rule_id"].as_i64().unwrap_or(0))
                        && r["effective_state"].as_str() == Some("FAIL")
                })
                .map(|r| s(r, "rule_name"))
                .collect();
            let _ = fails;
            (
                bad.is_empty(),
                format!("targeted rules still FAIL: {bad:?}"),
            )
        }
        _ => {
            // drift_pass against the pinned render
            let device = device_row(&conn, device_id).unwrap_or(json!({}));
            let render_id = t["manifest"]["source"]["render_id"].as_i64();
            match compute_drift(st, &conn, &device, None, render_id, actor) {
                Ok(d) => (
                    d["state"].as_str() == Some("PASS"),
                    format!("drift state {} ({})", s(&d, "state"), s(&d, "reason")),
                ),
                Err(_) => (false, "drift compute failed".into()),
            }
        }
    }
}

async fn poll_push_plan(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    // 1) poll RunForge for submitted/executing targets
    let (cfg, plan_snapshot, active) = {
        let conn = st.db.0.lock().unwrap();
        sweep_expired_artifacts(&conn, &a.username);
        let Some(plan) = push_plan_row(&conn, id) else {
            return err(StatusCode::NOT_FOUND, "push plan not found");
        };
        let active: Vec<Value> = push_targets(&conn, id)
            .into_iter()
            .filter(|t| ["submitted", "executing"].contains(&s(t, "state").as_str()))
            .collect();
        (runforge_config(&conn), plan, active)
    };
    let mut notes = vec![];
    for t in &active {
        let run_id = s(t, "runforge_execution_id");
        let device_id = t["device_id"].as_i64().unwrap_or(0);
        match runforge_http(&cfg, "GET", &format!("/api/runs/{run_id}"), None).await {
            Ok((200, run)) => {
                let status = run["status"].as_str().unwrap_or("unknown").to_string();
                match status.as_str() {
                    "success" => {
                        {
                            let conn = st.db.0.lock().unwrap();
                            let _ = conn.execute(
                                "UPDATE push_plan_targets SET state='verifying', updated=?1 WHERE id=?2",
                                rusqlite::params![db::now(), t["id"].as_i64().unwrap_or(0)]);
                            push_event(&conn, id, Some(device_id), "verifying", &a.username,
                                &json!({"runforge_execution_id": run_id,
                                        "note": "execution ack != verified; post-check collection next"}));
                        }
                        let (builtin_ok, why) = post_check_target(&st, &plan_snapshot, t, &a.username).await;
                        // ForgeWitness post gate: built-in verified is
                        // necessary but, with a pack attached, not
                        // sufficient — complete only on PASS / PWW+ack.
                        let (ok, why, post_state) = if builtin_ok {
                            let attached = {
                                let conn = st.db.0.lock().unwrap();
                                witness_attached(&witness_row(&conn, id))
                            };
                            if attached {
                                match witness_run_stage(&st, id, "post", &a.username, Some(device_id)).await {
                                    Ok((verdict, _)) => {
                                        let ack = {
                                            let conn = st.db.0.lock().unwrap();
                                            witness_row(&conn, id)
                                                .map(|r| witness_ack_for(&r, "post"))
                                                .unwrap_or(false)
                                        };
                                        if witness::gate_allows(&verdict, ack) {
                                            (true, format!("built-in verified; forgewitness post {verdict}"),
                                             "verified")
                                        } else {
                                            (false,
                                             format!("built-in verified but ForgeWitness post-check {verdict}: gate closed; rollback offered, never auto{}",
                                                     if verdict == "PASS_WITH_WARNINGS" { " (audited ack required)" } else { "" }),
                                             "witness_blocked_builtin_verified")
                                        }
                                    }
                                    Err(_) => (false,
                                        "ForgeWitness post-check unavailable: UNKNOWN, gate closed".into(),
                                        "witness_blocked_builtin_verified"),
                                }
                            } else {
                                (true, why, "verified")
                            }
                        } else {
                            (false, why, "failed")
                        };
                        let conn = st.db.0.lock().unwrap();
                        let new_state = if ok { "completed" } else { "verification_required" };
                        let _ = conn.execute(
                            "UPDATE push_plan_targets SET state=?1, post_check_state=?2, error=?3, updated=?4 WHERE id=?5",
                            rusqlite::params![new_state, post_state,
                                if ok { String::new() } else { why.clone() }, db::now(),
                                t["id"].as_i64().unwrap_or(0)]);
                        let _ = conn.execute(
                            "UPDATE executions SET state=?1, finished=?2 WHERE plan_id=?3 AND device_id=?4 AND finished IS NULL",
                            rusqlite::params![new_state, db::now(), id, device_id]);
                        push_event(&conn, id, Some(device_id), new_state, &a.username,
                            &json!({"runforge_execution_id": run_id, "post_check": why}));
                        notes.push(json!({"device_id": device_id, "state": new_state, "post_check": why}));
                    }
                    "failed" | "cancelled" | "unknown" => {
                        let conn = st.db.0.lock().unwrap();
                        let _ = conn.execute(
                            "UPDATE push_plan_targets SET state='failed', error=?1, updated=?2 WHERE id=?3",
                            rusqlite::params![format!("runforge run {status}"), db::now(),
                                t["id"].as_i64().unwrap_or(0)]);
                        let _ = conn.execute(
                            "UPDATE executions SET state='failed', finished=?1 WHERE plan_id=?2 AND device_id=?3 AND finished IS NULL",
                            rusqlite::params![db::now(), id, device_id]);
                        push_event(&conn, id, Some(device_id), "failed", &a.username,
                            &json!({"runforge_execution_id": run_id, "run_status": status}));
                        notes.push(json!({"device_id": device_id, "state": "failed"}));
                    }
                    _ => {
                        let conn = st.db.0.lock().unwrap();
                        let _ = conn.execute(
                            "UPDATE push_plan_targets SET state='executing', updated=?1 WHERE id=?2",
                            rusqlite::params![db::now(), t["id"].as_i64().unwrap_or(0)]);
                        notes.push(json!({"device_id": device_id, "state": "executing", "run_status": status}));
                    }
                }
            }
            Ok((status, resp)) => notes.push(json!({"device_id": device_id,
                "error": format!("runforge poll HTTP {status}: {}", resp["error"].as_str().unwrap_or(""))})),
            Err(e) => notes.push(json!({"device_id": device_id, "error": e})),
        }
    }
    // 1b) detach escape: witness-blocked targets whose built-in
    // post-check verified complete under built-in-gates-only after
    // an explicit audited detach (labelled in events/detail).
    {
        let conn = st.db.0.lock().unwrap();
        let row = witness_row(&conn, id);
        let detached = row.as_ref().map(|r| s(r, "state") == "detached").unwrap_or(false);
        // Ack path: post PWW + audited ack recorded after the poll
        // that blocked completion; re-poll completes (post run is
        // idempotent, no duplicate device hit).
        if witness_attached(&row) {
            let r = row.clone().unwrap();
            let verdict = s(&r, "post_verdict");
            if witness::gate_allows(&verdict, witness_ack_for(&r, "post")) {
                for t in push_targets(&conn, id) {
                    if s(&t, "state") == "verification_required"
                        && s(&t, "post_check_state") == "witness_blocked_builtin_verified"
                    {
                        let _ = conn.execute(
                            "UPDATE push_plan_targets SET state='completed',
                               post_check_state='verified', error='', updated=?1
                             WHERE id=?2",
                            rusqlite::params![db::now(), t["id"].as_i64().unwrap_or(0)],
                        );
                        push_event(&conn, id, t["device_id"].as_i64(),
                            "completed_witness_ack", &a.username,
                            &json!({"verdict": verdict,
                                    "note": "post PASS_WITH_WARNINGS acked; built-in had verified"}));
                        notes.push(json!({"device_id": t["device_id"],
                                          "state": "completed", "verdict": verdict}));
                    }
                }
            }
        }
        if detached {
            for t in push_targets(&conn, id) {
                if s(&t, "state") == "verification_required"
                    && s(&t, "post_check_state") == "witness_blocked_builtin_verified"
                {
                    let _ = conn.execute(
                        "UPDATE push_plan_targets SET state='completed',
                           post_check_state='verified_built_in_gates_only', error='', updated=?1
                         WHERE id=?2",
                        rusqlite::params![db::now(), t["id"].as_i64().unwrap_or(0)],
                    );
                    push_event(&conn, id, t["device_id"].as_i64(),
                        "completed_built_in_gates_only", &a.username,
                        &json!({"gate_label": witness::GATE_LABEL_BUILTIN,
                                "note": "completed after explicit witness detach; built-in post-check had verified"}));
                    notes.push(json!({"device_id": t["device_id"],
                                      "state": "completed",
                                      "gate_label": witness::GATE_LABEL_BUILTIN}));
                }
            }
        }
    }
    // 2) wave gating + abort + plan state rollup
    let (next_wave, rollup) = {
        let conn = st.db.0.lock().unwrap();
        let plan = push_plan_row(&conn, id).unwrap_or(json!({}));
        let targets = push_targets(&conn, id);
        let total = targets.len();
        let failures = targets
            .iter()
            .filter(|t| {
                ["failed", "verification_required", "invalidated"].contains(&s(t, "state").as_str())
            })
            .count();
        let abort = push::abort_triggered(
            failures,
            total,
            plan["abort_threshold_count"].as_i64().unwrap_or(0),
            plan["abort_threshold_percent"].as_i64().unwrap_or(0),
        );
        let pending_waves: Vec<i64> = targets
            .iter()
            .filter(|t| ["approved", "pending"].contains(&s(t, "state").as_str()))
            .map(|t| t["wave"].as_i64().unwrap_or(1))
            .collect();
        let in_flight = targets
            .iter()
            .any(|t| ["submitted", "executing", "verifying"].contains(&s(t, "state").as_str()));
        if abort && !pending_waves.is_empty() {
            let _ = conn.execute(
                "UPDATE push_plan_targets SET state='aborted', error='abort threshold reached; later waves stopped', updated=?1
                 WHERE plan_id=?2 AND state IN ('approved','pending')",
                rusqlite::params![db::now(), id]);
            push_event(
                &conn,
                id,
                None,
                "aborted",
                &a.username,
                &json!({"failures": failures, "total": total}),
            );
        }
        let targets = push_targets(&conn, id);
        let all_completed = targets.iter().all(|t| s(t, "state") == "completed");
        let any_failed = targets
            .iter()
            .any(|t| ["failed", "aborted", "invalidated"].contains(&s(t, "state").as_str()));
        let any_verify = targets
            .iter()
            .any(|t| s(t, "state") == "verification_required");
        let still_pending = targets
            .iter()
            .any(|t| ["approved", "pending"].contains(&s(t, "state").as_str()));
        let next = if !abort
            && !in_flight
            && still_pending
            && ["submitted", "executing", "verifying"].contains(&s(&plan, "state").as_str())
        {
            pending_waves.iter().min().cloned()
        } else {
            None
        };
        let rollup = if all_completed {
            Some("completed")
        } else if !in_flight && !still_pending && any_failed {
            Some("failed")
        } else if !in_flight && !still_pending && any_verify {
            Some("verification_required")
        } else if in_flight {
            Some("executing")
        } else {
            None
        };
        (next, rollup)
    };
    if let Some(wave) = next_wave {
        // Wave N+1 only after wave N verified (targets completed).
        match submit_wave(&st, id, wave, &a.username).await {
            Ok(v) => notes.push(json!({"next_wave_submitted": v})),
            Err(resp) => {
                let conn = st.db.0.lock().unwrap();
                let mut detail = push_plan_detail(&conn, id).unwrap_or(json!({}));
                detail["poll"] = json!(notes);
                detail["next_wave_error"] = json!("submit of next wave failed; see audit/events");
                let _ = resp;
                return Json(detail).into_response();
            }
        }
    } else if let Some(state) = rollup {
        let conn = st.db.0.lock().unwrap();
        let cur = push_plan_row(&conn, id)
            .map(|p| s(&p, "state"))
            .unwrap_or_default();
        if cur != state && push::can_transition(&cur, state) {
            let _ = transition_plan(&conn, id, state, &a.username, &json!({}));
            // Completed rollback marks the parent plan rolled_back.
            if state == "completed" {
                if let Some(plan) = push_plan_row(&conn, id) {
                    if s(&plan, "kind") == "rollback" {
                        if let Some(parent_id) = plan["parent_plan_id"].as_i64() {
                            if let Some(parent) = push_plan_row(&conn, parent_id) {
                                let pstate = s(&parent, "state");
                                if push::can_transition(&pstate, "rolled_back") {
                                    let _ = transition_plan(
                                        &conn,
                                        parent_id,
                                        "rolled_back",
                                        &a.username,
                                        &json!({"rollback_plan_id": id}),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        // auto-rollback (default off): verification failure triggers a
        // pre-authorized rollback plan submission.
        if state == "verification_required" {
            let plan = push_plan_row(&conn, id).unwrap_or(json!({}));
            if plan["auto_rollback"].as_i64().unwrap_or(0) == 1 && s(&plan, "kind") == "push" {
                notes.push(json!({"auto_rollback": "trigger via POST /rollback (pre-authorized by original approval); not auto-submitted in fixture scope"}));
            }
        }
    }
    let conn = st.db.0.lock().unwrap();
    let mut detail = push_plan_detail(&conn, id).unwrap_or(json!({}));
    detail["poll"] = json!(notes);
    Json(detail).into_response()
}

async fn rollback_push_plan(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    if !body["acknowledge_rollback_secret_transfer"]
        .as_bool()
        .unwrap_or(false)
    {
        return err(
            StatusCode::FORBIDDEN,
            "rollback artifact is the raw pre-push backup (secret material): \
             explicit acknowledge_rollback_secret_transfer=true required",
        );
    }
    let (inputs, parent) = {
        let conn = st.db.0.lock().unwrap();
        sweep_expired_artifacts(&conn, &a.username);
        let Some(plan) = push_plan_row(&conn, id) else {
            return err(StatusCode::NOT_FOUND, "push plan not found");
        };
        if ![
            "completed",
            "failed",
            "verification_required",
            "executing",
            "submitted",
        ]
        .contains(&s(&plan, "state").as_str())
        {
            return err(
                StatusCode::CONFLICT,
                &format!(
                    "rollback needs an executed/attempted plan, plan is {}",
                    s(&plan, "state")
                ),
            );
        }
        let mut inputs = vec![];
        for t in push_targets(&conn, id) {
            if !["completed", "failed", "verification_required"].contains(&s(&t, "state").as_str())
            {
                continue;
            }
            let device_id = t["device_id"].as_i64().unwrap_or(0);
            let device = device_row(&conn, device_id).unwrap_or(json!({}));
            let backup = backup_row(&conn, t["pre_backup_id"].as_i64().unwrap_or(0));
            let Some(backup) = backup else {
                return err(
                    StatusCode::CONFLICT,
                    "pre-push backup missing; rollback impossible",
                );
            };
            let raw = match decrypt_backup(&st, &conn, &backup) {
                Ok(r) => r,
                Err(e) => return e,
            };
            inputs.push(PlanTargetInput {
                device,
                artifact_text: raw,
                secret_material: true,
                source: json!({
                    "type": "rollback", "parent_plan_id": id,
                    "pre_push_backup_id": t["pre_backup_id"],
                    "pre_push_backup_hash": t["pre_backup_hash"],
                    "secret_refs": [],
                }),
                intended_hash: s(&t, "pre_backup_hash"),
            });
        }
        if inputs.is_empty() {
            return err(StatusCode::CONFLICT, "no executed targets to roll back");
        }
        (inputs, plan)
    };
    let conn = st.db.0.lock().unwrap();
    let ttl = setting_i64(&conn, "push_artifact_ttl_secs", 86400);
    let rollback_id = match create_push_plan_inner(
        &st,
        &conn,
        &a.username,
        &format!("rollback of plan {id} ({})", s(&parent, "name")),
        "rollback",
        "rollback",
        inputs,
        1,
        None,
        0,
        0,
        false,
        ttl,
        Some(id),
    ) {
        Ok(rid) => rid,
        Err(e) => return e,
    };
    push_event(
        &conn,
        id,
        None,
        "rollback_created",
        &a.username,
        &json!({"rollback_plan_id": rollback_id,
                "note": "rollback plan needs its own simulation+approval (SoD) before submit"}),
    );
    let mut detail = push_plan_detail(&conn, rollback_id).unwrap_or(json!({}));
    detail["parent_plan_id"] = json!(id);
    detail["note"] = json!(
        "rollback is a new hash-pinned plan: simulate -> approve -> submit via RunForge; \
         artifact is secret material, executor must not log/store inputs"
    );
    (StatusCode::CREATED, Json(detail)).into_response()
}

async fn list_executions(
    State(st): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let mut rows = db::rows_to_json(
        &conn,
        "SELECT e.*, d.name AS device_name, p.name AS plan_name
         FROM executions e JOIN devices d ON d.id=e.device_id
         JOIN push_plans p ON p.id=e.plan_id ORDER BY e.id DESC LIMIT 200",
        &[],
    );
    if let Some(v) = q.get("plan_id") {
        rows.retain(|r| r["plan_id"].as_i64().map(|x| x.to_string()) == Some(v.clone()));
    }
    if let Some(v) = q.get("device_id") {
        rows.retain(|r| r["device_id"].as_i64().map(|x| x.to_string()) == Some(v.clone()));
    }
    if let Some(v) = q.get("status") {
        rows.retain(|r| r["state"].as_str() == Some(v.as_str()));
    }
    if let Some(v) = q.get("actor") {
        rows.retain(|r| r["actor"].as_str() == Some(v.as_str()));
    }
    Json(json!({"executions": rows})).into_response()
}

// ---------- M5 Day-0 ZTP ----------
//
// Trust boundary (plan v2 P0-8): endpoint default-OFF, rate-limited,
// single-use short-TTL serial-bound token stored hashed only,
// bootstrap-only config (secret refs, no long-lived secrets),
// owner-confirm on first claim, enroll-then-rotate. Serial/MAC is
// enrollment-by-claim, not cryptographic identity. Plain HTTP is
// refused unless the operator explicitly acknowledges an isolated
// provisioning network; HTTPS listener is the preferred transport.

fn env_bool(name: &str) -> Option<bool> {
    std::env::var(name).ok().map(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn ztp_config(st: &AppState, conn: &rusqlite::Connection) -> Value {
    let enabled_env = env_bool("FORGECTM_ZTP_ENABLED");
    let enabled = enabled_env.unwrap_or_else(|| setting_i64(conn, "ztp_enabled", 0) == 1);
    let http_ack = env_bool("FORGECTM_ZTP_HTTP_ACK")
        .unwrap_or_else(|| setting_i64(conn, "ztp_http_ack_isolated_network", 0) == 1);
    json!({
        "enabled": enabled,
        "enabled_source": if enabled_env.is_some() { "env FORGECTM_ZTP_ENABLED" } else { "settings (default off)" },
        "http_ack_isolated_network": http_ack,
        "token_ttl_secs": setting_i64(conn, "ztp_token_ttl_secs", 900),
        "claim_ttl_secs": setting_i64(conn, "ztp_claim_ttl_secs", 86400),
        "callback_ttl_secs": setting_i64(conn, "ztp_callback_ttl_secs", 3600),
        "rate_limit_per_ip_per_min": setting_i64(conn, "ztp_rate_limit_per_ip_per_min", 30),
        "rate_limit_global_per_min": setting_i64(conn, "ztp_rate_limit_global_per_min", 120),
        "transport": {
            "https": st.ztp_tls_status,
            "http_allowed": http_ack,
            "warning": "Plain HTTP bootstrap is NOT secure: token+config cross the wire in clear. Use the HTTPS listener (FORGECTM_ZTP_TLS_CERT/KEY) or an isolated provisioning network you explicitly acknowledge. Serial/MAC is enrollment-by-claim, not cryptographic identity.",
        },
        "device_routes": ["/ztp/v1/claim", "/ztp/v1/claim/status", "/ztp/v1/config", "/ztp/v1/callback"],
        "label": "simulated_fixture_tested; no real device/DHCP tested, lab capture owed",
    })
}

fn sweep_ztp(conn: &rusqlite::Connection) {
    let now = db::now();
    let claim_ttl = setting_i64(conn, "ztp_claim_ttl_secs", 86400);
    let _ = conn.execute(
        "UPDATE ztp_enrollments SET state='expired', updated=?1
         WHERE state='claimed_pending_confirm' AND claimed_at IS NOT NULL AND claimed_at < ?2",
        rusqlite::params![now, now - claim_ttl],
    );
    let _ = conn.execute(
        "UPDATE ztp_enrollments SET state='expired', updated=?1
         WHERE state='token_issued' AND token_expires_at IS NOT NULL AND token_expires_at < ?1
           AND token_used_at IS NULL",
        rusqlite::params![now],
    );
}

#[allow(clippy::too_many_arguments)]
fn ztp_attempt(
    conn: &rusqlite::Connection,
    enrollment_id: Option<i64>,
    serial: &str,
    mac: &str,
    ip: &str,
    action: &str,
    result: &str,
    alert: bool,
    detail: &str,
) {
    let _ = conn.execute(
        "INSERT INTO ztp_attempts(enrollment_id,serial,mac,source_ip,action,result,alert,detail,created)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        rusqlite::params![
            enrollment_id,
            serial,
            mac,
            ip,
            action,
            result,
            alert as i64,
            detail,
            db::now()
        ],
    );
    db::audit(
        conn,
        &format!("ztp-device:{serial}"),
        &format!("ztp.{action}"),
        &format!("ztp:{serial}"),
        &json!({"result": result, "alert": alert, "source_ip": ip, "detail": detail}),
    );
}

fn peer_ip(ci: &Option<ConnectInfo<std::net::SocketAddr>>) -> String {
    ci.as_ref()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "unknown".into())
}

/// Rate-limit + enabled + transport gate for every device-facing call.
/// Every refusal is recorded as an attempt (alert where relevant).
fn ztp_guard(
    st: &AppState,
    ip: &str,
    serial: &str,
    mac: &str,
    action: &str,
) -> Result<(), Response> {
    let conn = st.db.0.lock().unwrap();
    let cfg = ztp_config(st, &conn);
    let now = db::now();
    let per_ip = cfg["rate_limit_per_ip_per_min"].as_i64().unwrap_or(30);
    let global = cfg["rate_limit_global_per_min"].as_i64().unwrap_or(120);
    {
        let mut map = st.ztp_rate.lock().unwrap();
        let ip_key = format!("ip:{ip}");
        let (ok_ip, kept_ip) = ztp::rate_limit_check(
            map.get(&ip_key).map(|v| v.as_slice()).unwrap_or(&[]),
            now,
            60,
            per_ip,
        );
        let (ok_g, kept_g) = ztp::rate_limit_check(
            map.get("global").map(|v| v.as_slice()).unwrap_or(&[]),
            now,
            60,
            global,
        );
        if !ok_ip || !ok_g {
            map.insert(ip_key, kept_ip);
            map.insert("global".into(), kept_g);
            drop(map);
            ztp_attempt(
                &conn,
                None,
                serial,
                mac,
                ip,
                action,
                "rate_limited",
                true,
                "429: ZTP rate limit exceeded",
            );
            let mut resp = err(
                StatusCode::TOO_MANY_REQUESTS,
                "ZTP rate limit exceeded; retry later",
            );
            resp.headers_mut()
                .insert(header::RETRY_AFTER, "60".parse().unwrap());
            return Err(resp);
        }
        let mut v = kept_ip;
        v.push(now);
        map.insert(ip_key, v);
        let mut g = kept_g;
        g.push(now);
        map.insert("global".into(), g);
    }
    if !cfg["enabled"].as_bool().unwrap_or(false) {
        ztp_attempt(
            &conn,
            None,
            serial,
            mac,
            ip,
            action,
            "endpoint_disabled",
            false,
            "ZTP endpoint is default-off; enable in Settings or FORGECTM_ZTP_ENABLED=1",
        );
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "ZTP endpoint disabled (default-off); operator must enable it explicitly",
        ));
    }
    if !st.ztp_tls && !cfg["http_ack_isolated_network"].as_bool().unwrap_or(false) {
        ztp_attempt(
            &conn,
            None,
            serial,
            mac,
            ip,
            action,
            "http_not_acknowledged",
            true,
            "plain HTTP bootstrap refused: not secure",
        );
        return Err(err(
            StatusCode::FORBIDDEN,
            "plain HTTP bootstrap refused: HTTP is not secure. Use the HTTPS ZTP listener (FORGECTM_ZTP_TLS_CERT/KEY) or explicitly acknowledge an isolated provisioning network in Settings (ztp_http_ack_isolated_network)",
        ));
    }
    Ok(())
}

const ZTP_COLS: &str = "id,serial,mac,device_id,device_name,site,country,role,vendor,os_family,\
    template_id,template_version,selector,bootstrap_cred_ref,state,allowlisted,config_hash,\
    secret_refs,token_issued_at,token_expires_at,token_used_at,callback_expires_at,\
    claimed_at,confirmed_by,confirmed_at,delivered_at,enrolled_at,rotation_state,\
    reject_reason,created_by,created,updated";

fn enrollment_row(conn: &rusqlite::Connection, id: i64) -> Option<Value> {
    // selector_json/secret_refs_json are renamed by rows_to_json suffix rule
    let sql = format!(
        "SELECT {} FROM ztp_enrollments WHERE id=?1",
        ZTP_COLS
            .replace("selector,", "selector_json,")
            .replace("secret_refs,", "secret_refs_json,")
    );
    db::rows_to_json(conn, &sql, &[&id]).into_iter().next()
}

fn enrollment_by_serial(conn: &rusqlite::Connection, serial: &str) -> Option<Value> {
    let id: Option<i64> = conn
        .query_row(
            "SELECT id FROM ztp_enrollments WHERE serial=?1",
            rusqlite::params![ztp::normalize_serial(serial)],
            |r| r.get(0),
        )
        .ok();
    id.and_then(|i| enrollment_row(conn, i))
}

fn ztp_transition(
    conn: &rusqlite::Connection,
    id: i64,
    from: &str,
    to: &str,
) -> Result<(), Response> {
    if !ztp::can_transition(from, to) {
        return Err(err(
            StatusCode::CONFLICT,
            &format!("illegal ZTP state transition {from} -> {to}"),
        ));
    }
    let _ = conn.execute(
        "UPDATE ztp_enrollments SET state=?1, updated=?2 WHERE id=?3",
        rusqlite::params![to, db::now(), id],
    );
    Ok(())
}

/// Render the bootstrap config at confirm time and pin its hash.
/// Secret refs only; the stored/delivered text is the redacted render.
fn render_bootstrap(
    conn: &rusqlite::Connection,
    enr: &Value,
    actor: &str,
) -> Result<Value, Response> {
    let id = enr["id"].as_i64().unwrap_or(0);
    let template_id = enr["template_id"].as_i64().ok_or_else(|| {
        err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "template_id required to confirm (bootstrap template)",
        )
    })?;
    // resolve or create the device record (collection stays OFF)
    let device_id = match enr["device_id"].as_i64() {
        Some(d) => d,
        None => {
            let name = s(enr, "device_name");
            if name.is_empty() {
                return Err(err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "device_id or device_name required to confirm",
                ));
            }
            let body = json!({"name": name, "site": s(enr,"site"), "country": s(enr,"country"),
                "role": s(enr,"role"), "vendor": s(enr,"vendor"), "os_family": s(enr,"os_family"),
                "tags": ["ztp"], "vars": {}});
            upsert_device(conn, &body, "ztp")
                .map_err(|e| err(StatusCode::UNPROCESSABLE_ENTITY, &e))?
        }
    };
    let device = device_row(conn, device_id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "device not found"))?;
    let (t, version, text) = template_body(conn, template_id, enr["template_version"].as_i64())
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "template/version not found"))?;
    let mut vars = merged_vars(conn, &device);
    vars = render::deep_merge(
        vars,
        json!({"ztp": {"serial": s(enr,"serial"), "mac": s(enr,"mac"),
            "enrollment_id": id, "bootstrap_cred_ref": s(enr,"bootstrap_cred_ref"),
            "bootstrap_only": true}}),
    );
    let ctx = render::render_context(&device, vars);
    let out = render::render_template(&text, &ctx).map_err(err_issues)?;
    let hash = render::sha256_hex(&out.text);
    let _ = conn.execute(
        "UPDATE ztp_enrollments SET device_id=?1, template_id=?2, template_version=?3,
         config_hash=?4, config_redacted=?5, secret_refs_json=?6, updated=?7 WHERE id=?8",
        rusqlite::params![
            device_id,
            template_id,
            version,
            hash,
            out.text,
            Value::Array(out.secret_refs.clone()).to_string(),
            db::now(),
            id
        ],
    );
    let _ = conn.execute(
        "INSERT INTO renders(template_id,template_version,device_id,device_name,redacted_text,hash,secret_refs_json,variable_snapshot_json,validation_json,created_by,created)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        rusqlite::params![
            template_id,
            version,
            device_id,
            s(&device, "name"),
            out.text,
            hash,
            Value::Array(out.secret_refs.clone()).to_string(),
            render::redact_variables(&ctx).to_string(),
            json!({"ztp_enrollment_id": id, "template": s(&t, "name")}).to_string(),
            actor,
            db::now()
        ],
    );
    Ok(json!({"device_id": device_id, "template_id": template_id,
              "template_version": version, "config_hash": hash,
              "secret_refs": out.secret_refs}))
}

fn issue_ztp_token(
    st: &AppState,
    conn: &rusqlite::Connection,
    enr: &Value,
    actor: &str,
) -> Result<String, Response> {
    let id = enr["id"].as_i64().unwrap_or(0);
    let serial = s(enr, "serial");
    let ttl = ztp_config(st, conn)["token_ttl_secs"]
        .as_i64()
        .unwrap_or(900)
        .clamp(10, 86400);
    let token = ztp::new_token();
    let now = db::now();
    let _ = conn.execute(
        "UPDATE ztp_enrollments SET token_hash=?1, token_issued_at=?2,
         token_expires_at=?3, token_used_at=NULL, updated=?2 WHERE id=?4",
        rusqlite::params![ztp::bound_token_hash(&serial, &token), now, now + ttl, id],
    );
    ztp_transition(conn, id, &s(enr, "state"), "token_issued")?;
    db::audit(
        conn,
        actor,
        "ztp.token_issue",
        &format!("ztp:{serial}"),
        &json!({"enrollment_id": id, "ttl_secs": ttl, "token_shown_once": true}),
    );
    Ok(token)
}

// ----- operator routes (/api/ztp/*, auth + RBAC) -----

async fn ztp_status_ep(State(st): State<AppState>) -> Response {
    let conn = st.db.0.lock().unwrap();
    sweep_ztp(&conn);
    let count = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap_or(0);
    Json(json!({
        "ztp": ztp_config(&st, &conn),
        "pending_claims": count("SELECT COUNT(*) FROM ztp_enrollments WHERE state='claimed_pending_confirm'"),
        "enrolled": count("SELECT COUNT(*) FROM ztp_enrollments WHERE state='enrolled'"),
        "alerts_24h": count(&format!("SELECT COUNT(*) FROM ztp_attempts WHERE alert=1 AND created>{}", db::now() - 86400)),
        "by_state": db::rows_to_json(&conn, "SELECT state, COUNT(*) AS n FROM ztp_enrollments GROUP BY state", &[]),
    }))
    .into_response()
}

async fn list_enrollments(
    State(st): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    sweep_ztp(&conn);
    let sql = format!(
        "SELECT {} FROM ztp_enrollments ORDER BY id DESC LIMIT 200",
        ZTP_COLS
            .replace("selector,", "selector_json,")
            .replace("secret_refs,", "secret_refs_json,")
    );
    let mut rows = db::rows_to_json(&conn, &sql, &[]);
    if let Some(state) = q.get("state") {
        rows.retain(|r| r["state"].as_str() == Some(state.as_str()));
    }
    Json(json!({"enrollments": rows,
        "note": "serial/MAC = enrollment-by-claim, not cryptographic identity; tokens stored hashed only, never listed"}))
    .into_response()
}

async fn create_enrollment(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    Json(body): Json<Value>,
) -> Response {
    let serial = ztp::normalize_serial(&s(&body, "serial"));
    if !ztp::valid_serial(&serial) {
        return err(
            StatusCode::BAD_REQUEST,
            "valid serial required (4-64 chars: letters/digits/-/_/.)",
        );
    }
    let mac_raw = s(&body, "mac");
    if !ztp::valid_mac(&mac_raw) {
        return err(StatusCode::BAD_REQUEST, "invalid MAC address");
    }
    let mac = ztp::normalize_mac(&mac_raw).unwrap_or_default();
    let cred_ref = s(&body, "bootstrap_cred_ref");
    if !ztp::valid_bootstrap_cred_ref(&cred_ref) {
        return err(
            StatusCode::BAD_REQUEST,
            "bootstrap_cred_ref must be a reference (env:NAME, file:/path, vault://path), never a plaintext credential",
        );
    }
    if body.get("password").is_some() || body.get("credential").is_some() {
        return err(
            StatusCode::BAD_REQUEST,
            "plaintext credentials are never accepted; use bootstrap_cred_ref",
        );
    }
    let conn = st.db.0.lock().unwrap();
    if enrollment_by_serial(&conn, &serial).is_some() {
        return err(
            StatusCode::CONFLICT,
            "serial already has an enrollment (allowlist is unique per serial)",
        );
    }
    if let Some(tid) = body["template_id"].as_i64() {
        if template_row(&conn, tid).is_none() {
            return err(StatusCode::NOT_FOUND, "template not found");
        }
    }
    if let Some(did) = body["device_id"].as_i64() {
        if device_row(&conn, did).is_none() {
            return err(StatusCode::NOT_FOUND, "device not found");
        }
    }
    let now = db::now();
    let _ = conn.execute(
        "INSERT INTO ztp_enrollments(serial,mac,device_id,device_name,site,country,role,vendor,os_family,template_id,template_version,selector_json,bootstrap_cred_ref,state,allowlisted,created_by,created,updated)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'expected',1,?14,?15,?15)",
        rusqlite::params![
            serial,
            mac,
            body["device_id"].as_i64(),
            s(&body, "device_name"),
            s(&body, "site"),
            s(&body, "country"),
            s(&body, "role"),
            s(&body, "vendor"),
            s(&body, "os_family"),
            body["template_id"].as_i64(),
            body["template_version"].as_i64(),
            body.get("selector").cloned().unwrap_or(json!({})).to_string(),
            cred_ref,
            a.username,
            now
        ],
    );
    let id = conn.last_insert_rowid();
    db::audit(
        &conn,
        &a.username,
        "ztp.allowlist_create",
        &format!("ztp:{serial}"),
        &json!({"enrollment_id": id}),
    );
    (
        StatusCode::CREATED,
        Json(json!({"enrollment": enrollment_row(&conn, id)})),
    )
        .into_response()
}

async fn get_enrollment(State(st): State<AppState>, AxPath(id): AxPath<i64>) -> Response {
    let conn = st.db.0.lock().unwrap();
    sweep_ztp(&conn);
    let Some(mut enr) = enrollment_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "enrollment not found");
    };
    let preview: String = conn
        .query_row(
            "SELECT config_redacted FROM ztp_enrollments WHERE id=?1",
            rusqlite::params![id],
            |r| r.get(0),
        )
        .unwrap_or_default();
    enr["config_preview_redacted"] = json!(preview);
    enr["attempts"] = json!(db::rows_to_json(
        &conn,
        "SELECT * FROM ztp_attempts WHERE enrollment_id=?1 ORDER BY id DESC LIMIT 50",
        &[&id]
    ));
    Json(json!({"enrollment": enr})).into_response()
}

async fn confirm_enrollment(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    sweep_ztp(&conn);
    let Some(mut enr) = enrollment_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "enrollment not found");
    };
    let state = s(&enr, "state");
    if !["claimed_pending_confirm", "confirmed"].contains(&state.as_str()) {
        return err(
            StatusCode::CONFLICT,
            &format!("cannot confirm from state {state} (claim first, or re-confirm after delivery via issue-token reconfirm)"),
        );
    }
    // operator may assign/override target at confirm time
    for (field, col) in [
        ("device_name", "device_name"),
        ("site", "site"),
        ("country", "country"),
        ("role", "role"),
        ("vendor", "vendor"),
        ("os_family", "os_family"),
        ("bootstrap_cred_ref", "bootstrap_cred_ref"),
    ] {
        if let Some(v) = body[field].as_str() {
            if field == "bootstrap_cred_ref" && !ztp::valid_bootstrap_cred_ref(v) {
                return err(
                    StatusCode::BAD_REQUEST,
                    "bootstrap_cred_ref must be a reference, never plaintext",
                );
            }
            let _ = conn.execute(
                &format!("UPDATE ztp_enrollments SET {col}=?1 WHERE id=?2"),
                rusqlite::params![v, id],
            );
            enr[field] = json!(v);
        }
    }
    for field in ["device_id", "template_id", "template_version"] {
        if let Some(v) = body[field].as_i64() {
            let _ = conn.execute(
                &format!("UPDATE ztp_enrollments SET {field}=?1 WHERE id=?2"),
                rusqlite::params![v, id],
            );
            enr[field] = json!(v);
        }
    }
    let rendered = match render_bootstrap(&conn, &enr, &a.username) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if let Err(e) = ztp_transition(&conn, id, &state, "confirmed") {
        return e;
    }
    let _ = conn.execute(
        "UPDATE ztp_enrollments SET confirmed_by=?1, confirmed_at=?2 WHERE id=?3",
        rusqlite::params![a.username, db::now(), id],
    );
    db::audit(
        &conn,
        &a.username,
        "ztp.confirm",
        &format!("ztp:{}", s(&enr, "serial")),
        &json!({"enrollment_id": id, "config_hash": rendered["config_hash"]}),
    );
    Json(json!({"enrollment": enrollment_row(&conn, id), "rendered": rendered,
        "next": "device polls /ztp/v1/claim/status with its claim receipt to receive the single-use token once, or operator issues a token via /issue-token"}))
    .into_response()
}

async fn reject_enrollment(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    sweep_ztp(&conn);
    let Some(enr) = enrollment_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "enrollment not found");
    };
    if let Err(e) = ztp_transition(&conn, id, &s(&enr, "state"), "rejected") {
        return e;
    }
    let _ = conn.execute(
        "UPDATE ztp_enrollments SET reject_reason=?1, token_hash='', claim_receipt_hash='' WHERE id=?2",
        rusqlite::params![s(&body, "reason"), id],
    );
    db::audit(
        &conn,
        &a.username,
        "ztp.reject",
        &format!("ztp:{}", s(&enr, "serial")),
        &json!({"enrollment_id": id, "reason": s(&body, "reason")}),
    );
    Json(json!({"enrollment": enrollment_row(&conn, id)})).into_response()
}

async fn revoke_enrollment(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    sweep_ztp(&conn);
    let Some(enr) = enrollment_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "enrollment not found");
    };
    if let Err(e) = ztp_transition(&conn, id, &s(&enr, "state"), "revoked") {
        return e;
    }
    let _ = conn.execute(
        "UPDATE ztp_enrollments SET token_hash='', callback_token_hash='', claim_receipt_hash='' WHERE id=?1",
        rusqlite::params![id],
    );
    db::audit(
        &conn,
        &a.username,
        "ztp.revoke",
        &format!("ztp:{}", s(&enr, "serial")),
        &json!({"enrollment_id": id}),
    );
    Json(json!({"enrollment": enrollment_row(&conn, id)})).into_response()
}

async fn issue_token_ep(
    State(st): State<AppState>,
    Extension(a): Extension<Actor>,
    AxPath(id): AxPath<i64>,
    Json(body): Json<Value>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    sweep_ztp(&conn);
    let Some(enr) = enrollment_row(&conn, id) else {
        return err(StatusCode::NOT_FOUND, "enrollment not found");
    };
    let state = s(&enr, "state");
    // re-delivery after delivery/enrollment requires explicit re-confirm
    if ["config_delivered", "enrolled"].contains(&state.as_str()) {
        if !body["reconfirm"].as_bool().unwrap_or(false) {
            return err(
                StatusCode::CONFLICT,
                "re-delivery requires re-confirm: pass {\"reconfirm\": true} (re-renders bootstrap config, new token)",
            );
        }
        if let Err(e) = render_bootstrap(&conn, &enr, &a.username) {
            return e;
        }
        if let Err(e) = ztp_transition(&conn, id, &state, "confirmed") {
            return e;
        }
        let _ = conn.execute(
            "UPDATE ztp_enrollments SET confirmed_by=?1, confirmed_at=?2, callback_token_hash='' WHERE id=?3",
            rusqlite::params![a.username, db::now(), id],
        );
        db::audit(
            &conn,
            &a.username,
            "ztp.reconfirm",
            &format!("ztp:{}", s(&enr, "serial")),
            &json!({"enrollment_id": id}),
        );
    } else if !["confirmed", "token_issued"].contains(&state.as_str()) {
        return err(
            StatusCode::CONFLICT,
            &format!("cannot issue token from state {state} (confirm the claim first)"),
        );
    }
    let enr = enrollment_row(&conn, id).unwrap();
    match issue_ztp_token(&st, &conn, &enr, &a.username) {
        Ok(token) => Json(json!({"token": token, "shown_once": true,
            "serial": s(&enr, "serial"),
            "expires_at": enrollment_row(&conn, id).map(|e| e["token_expires_at"].clone()),
            "warning": "single-use, serial-bound; shown once, stored hashed only"}))
        .into_response(),
        Err(e) => e,
    }
}

async fn list_ztp_attempts(
    State(st): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let conn = st.db.0.lock().unwrap();
    let limit: i64 = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .min(500);
    let rows = if q.get("alerts").map(|v| v == "true").unwrap_or(false) {
        db::rows_to_json(
            &conn,
            "SELECT * FROM ztp_attempts WHERE alert=1 ORDER BY id DESC LIMIT ?1",
            &[&limit],
        )
    } else {
        db::rows_to_json(
            &conn,
            "SELECT * FROM ztp_attempts ORDER BY id DESC LIMIT ?1",
            &[&limit],
        )
    };
    Json(json!({"attempts": rows})).into_response()
}

// ----- device routes (/ztp/v1/*, token/receipt auth only) -----

async fn ztp_claim(
    State(st): State<AppState>,
    ci: Option<ConnectInfo<std::net::SocketAddr>>,
    Json(body): Json<Value>,
) -> Response {
    let ip = peer_ip(&ci);
    let serial = ztp::normalize_serial(&s(&body, "serial"));
    let mac_raw = s(&body, "mac");
    if let Err(e) = ztp_guard(&st, &ip, &serial, &mac_raw, "claim") {
        return e;
    }
    let conn = st.db.0.lock().unwrap();
    if !ztp::valid_serial(&serial) {
        ztp_attempt(
            &conn,
            None,
            &serial,
            &mac_raw,
            &ip,
            "claim",
            "invalid_serial",
            true,
            "",
        );
        return err(StatusCode::BAD_REQUEST, "valid serial required");
    }
    if !ztp::valid_mac(&mac_raw) {
        ztp_attempt(
            &conn,
            None,
            &serial,
            &mac_raw,
            &ip,
            "claim",
            "invalid_mac",
            true,
            "",
        );
        return err(StatusCode::BAD_REQUEST, "invalid MAC address");
    }
    let mac = ztp::normalize_mac(&mac_raw).unwrap_or_default();
    sweep_ztp(&conn);
    let now = db::now();
    let receipt = ztp::new_claim_receipt();
    let receipt_hash = ztp::bound_token_hash(&serial, &receipt);
    match enrollment_by_serial(&conn, &serial) {
        None => {
            // non-allowlisted claim: recorded, pending owner confirm, alert
            let _ = conn.execute(
                "INSERT INTO ztp_enrollments(serial,mac,state,allowlisted,claim_receipt_hash,claimed_at,created_by,created,updated)
                 VALUES(?1,?2,'claimed_pending_confirm',0,?3,?4,'ztp-claim',?4,?4)",
                rusqlite::params![serial, mac, receipt_hash, now],
            );
            let id = conn.last_insert_rowid();
            ztp_attempt(
                &conn,
                Some(id),
                &serial,
                &mac,
                &ip,
                "claim",
                "pending_confirm_not_allowlisted",
                true,
                "serial not on allowlist; owner confirmation required",
            );
            (
                StatusCode::ACCEPTED,
                Json(json!({"enrollment_id": id,
                "state": "claimed_pending_confirm", "allowlisted": false,
                "claim_receipt": receipt,
                "message": "claim recorded; owner confirmation required before any token/config"})),
            )
                .into_response()
        }
        Some(enr) => {
            let id = enr["id"].as_i64().unwrap_or(0);
            let state = s(&enr, "state");
            let known_mac = s(&enr, "mac");
            if !known_mac.is_empty() && !mac.is_empty() && known_mac != mac {
                ztp_attempt(
                    &conn,
                    Some(id),
                    &serial,
                    &mac,
                    &ip,
                    "claim",
                    "mac_mismatch",
                    true,
                    "claimed MAC differs from allowlist MAC",
                );
                return err(
                    StatusCode::CONFLICT,
                    "MAC does not match the allowlisted MAC for this serial",
                );
            }
            match state.as_str() {
                "expected" | "rejected" | "expired" | "revoked" => {
                    if let Err(e) = ztp_transition(&conn, id, &state, "claimed_pending_confirm") {
                        return e;
                    }
                    let _ = conn.execute(
                        "UPDATE ztp_enrollments SET mac=CASE WHEN mac='' THEN ?1 ELSE mac END,
                         claim_receipt_hash=?2, claimed_at=?3, token_hash='', callback_token_hash='' WHERE id=?4",
                        rusqlite::params![mac, receipt_hash, now, id],
                    );
                    ztp_attempt(
                        &conn,
                        Some(id),
                        &serial,
                        &mac,
                        &ip,
                        "claim",
                        "pending_confirm",
                        false,
                        "allowlisted serial claimed; owner confirmation required (first claim)",
                    );
                    (StatusCode::ACCEPTED, Json(json!({"enrollment_id": id,
                        "state": "claimed_pending_confirm",
                        "allowlisted": enr["allowlisted"].as_i64().unwrap_or(0) == 1,
                        "claim_receipt": receipt,
                        "message": "claim recorded; owner confirmation required before any token/config"})))
                    .into_response()
                }
                "claimed_pending_confirm" => {
                    // retry: rotate receipt so a lost receipt is recoverable
                    let _ = conn.execute(
                        "UPDATE ztp_enrollments SET claim_receipt_hash=?1, claimed_at=?2 WHERE id=?3",
                        rusqlite::params![receipt_hash, now, id],
                    );
                    ztp_attempt(
                        &conn,
                        Some(id),
                        &serial,
                        &mac,
                        &ip,
                        "claim",
                        "pending_confirm_retry",
                        true,
                        "duplicate claim while pending; receipt rotated",
                    );
                    (
                        StatusCode::ACCEPTED,
                        Json(json!({"enrollment_id": id,
                        "state": "claimed_pending_confirm", "claim_receipt": receipt,
                        "message": "already pending owner confirmation; receipt rotated"})),
                    )
                        .into_response()
                }
                other => {
                    ztp_attempt(
                        &conn,
                        Some(id),
                        &serial,
                        &mac,
                        &ip,
                        "claim",
                        "already_claimed",
                        true,
                        &format!("state={other}"),
                    );
                    err(
                        StatusCode::CONFLICT,
                        &format!("serial already in state {other}; re-provisioning requires operator re-confirm"),
                    )
                }
            }
        }
    }
}

async fn ztp_claim_status(
    State(st): State<AppState>,
    ci: Option<ConnectInfo<std::net::SocketAddr>>,
    Json(body): Json<Value>,
) -> Response {
    let ip = peer_ip(&ci);
    let serial = ztp::normalize_serial(&s(&body, "serial"));
    if let Err(e) = ztp_guard(&st, &ip, &serial, "", "claim_status") {
        return e;
    }
    let conn = st.db.0.lock().unwrap();
    sweep_ztp(&conn);
    let Some(enr) = enrollment_by_serial(&conn, &serial) else {
        ztp_attempt(
            &conn,
            None,
            &serial,
            "",
            &ip,
            "claim_status",
            "unknown_serial",
            true,
            "",
        );
        return err(StatusCode::UNAUTHORIZED, "unknown serial or receipt");
    };
    let id = enr["id"].as_i64().unwrap_or(0);
    let stored: String = conn
        .query_row(
            "SELECT claim_receipt_hash FROM ztp_enrollments WHERE id=?1",
            rusqlite::params![id],
            |r| r.get(0),
        )
        .unwrap_or_default();
    if !ztp::verify_bound_token(&serial, &s(&body, "claim_receipt"), &stored) {
        ztp_attempt(
            &conn,
            Some(id),
            &serial,
            "",
            &ip,
            "claim_status",
            "bad_receipt",
            true,
            "",
        );
        return err(StatusCode::UNAUTHORIZED, "unknown serial or receipt");
    }
    let state = s(&enr, "state");
    match state.as_str() {
        "confirmed" => match issue_ztp_token(&st, &conn, &enr, &format!("ztp-device:{serial}")) {
            Ok(token) => {
                ztp_attempt(
                    &conn,
                    Some(id),
                    &serial,
                    "",
                    &ip,
                    "claim_status",
                    "token_issued",
                    false,
                    "token delivered once via claim status",
                );
                Json(json!({"enrollment_id": id, "state": "token_issued",
                    "token": token, "shown_once": true,
                    "config_url": "/ztp/v1/config",
                    "config_hash": enr["config_hash"],
                    "expires_at": enrollment_row(&conn, id).map(|e| e["token_expires_at"].clone())}))
                .into_response()
            }
            Err(e) => e,
        },
        "token_issued" => Json(json!({"enrollment_id": id, "state": state,
            "token_shown_once": true,
            "message": "token already issued and shown once; operator can re-issue"}))
        .into_response(),
        _ => Json(json!({"enrollment_id": id, "state": state})).into_response(),
    }
}

fn bearer(headers: &axum::http::HeaderMap) -> String {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .to_string()
}

fn header_str(headers: &axum::http::HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

async fn ztp_config_ep(
    State(st): State<AppState>,
    ci: Option<ConnectInfo<std::net::SocketAddr>>,
    req: Request,
) -> Response {
    let ip = peer_ip(&ci);
    let serial = ztp::normalize_serial(&header_str(req.headers(), "x-forgectm-serial"));
    let token = bearer(req.headers());
    if let Err(e) = ztp_guard(&st, &ip, &serial, "", "config") {
        return e;
    }
    let conn = st.db.0.lock().unwrap();
    sweep_ztp(&conn);
    let Some(enr) = enrollment_by_serial(&conn, &serial) else {
        ztp_attempt(
            &conn,
            None,
            &serial,
            "",
            &ip,
            "config",
            "unknown_serial",
            true,
            "",
        );
        return err(StatusCode::UNAUTHORIZED, "invalid serial or token");
    };
    let id = enr["id"].as_i64().unwrap_or(0);
    let (stored, used_at, expires_at, config): (String, Option<i64>, Option<i64>, String) = conn
        .query_row(
            "SELECT token_hash, token_used_at, token_expires_at, config_redacted FROM ztp_enrollments WHERE id=?1",
            rusqlite::params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap_or_default();
    if used_at.is_some() {
        ztp_attempt(
            &conn,
            Some(id),
            &serial,
            "",
            &ip,
            "config",
            "token_replay",
            true,
            "single-use token presented again after delivery",
        );
        return err(
            StatusCode::GONE,
            "token already used (single-use); re-delivery requires operator re-confirm + new token",
        );
    }
    if !ztp::verify_bound_token(&serial, &token, &stored) {
        ztp_attempt(
            &conn,
            Some(id),
            &serial,
            "",
            &ip,
            "config",
            "bad_token",
            true,
            "token does not verify for this serial (serial-bound)",
        );
        return err(StatusCode::UNAUTHORIZED, "invalid serial or token");
    }
    if expires_at.map(|e| e < db::now()).unwrap_or(true) {
        let _ = ztp_transition(&conn, id, &s(&enr, "state"), "expired");
        ztp_attempt(
            &conn,
            Some(id),
            &serial,
            "",
            &ip,
            "config",
            "token_expired",
            true,
            "",
        );
        return err(StatusCode::GONE, "token expired; operator must re-issue");
    }
    if s(&enr, "state") != "token_issued" {
        ztp_attempt(
            &conn,
            Some(id),
            &serial,
            "",
            &ip,
            "config",
            "wrong_state",
            true,
            &format!("state={}", s(&enr, "state")),
        );
        return err(
            StatusCode::CONFLICT,
            &format!(
                "enrollment state {} cannot deliver config",
                s(&enr, "state")
            ),
        );
    }
    // deliver once: burn token, issue single-use callback token
    let callback = ztp::new_token();
    let cb_ttl = ztp_config(&st, &conn)["callback_ttl_secs"]
        .as_i64()
        .unwrap_or(3600)
        .clamp(60, 86400);
    let now = db::now();
    let _ = conn.execute(
        "UPDATE ztp_enrollments SET token_used_at=?1, delivered_at=?1,
         callback_token_hash=?2, callback_expires_at=?3, callback_used_at=NULL WHERE id=?4",
        rusqlite::params![
            now,
            ztp::bound_token_hash(&serial, &callback),
            now + cb_ttl,
            id
        ],
    );
    if let Err(e) = ztp_transition(&conn, id, "token_issued", "config_delivered") {
        return e;
    }
    ztp_attempt(
        &conn,
        Some(id),
        &serial,
        "",
        &ip,
        "config",
        "delivered",
        false,
        &format!("config_hash={}", s(&enr, "config_hash")),
    );
    let mut resp = (StatusCode::OK, config).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        "text/plain; charset=utf-8".parse().unwrap(),
    );
    h.insert(
        "x-forgectm-config-hash",
        s(&enr, "config_hash").parse().unwrap(),
    );
    h.insert("x-forgectm-enrollment-id", id.to_string().parse().unwrap());
    h.insert("x-forgectm-callback-token", callback.parse().unwrap());
    h.insert(
        "x-forgectm-callback-expires-at",
        (now + cb_ttl).to_string().parse().unwrap(),
    );
    resp
}

async fn ztp_callback(
    State(st): State<AppState>,
    ci: Option<ConnectInfo<std::net::SocketAddr>>,
    headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let ip = peer_ip(&ci);
    let serial = ztp::normalize_serial(&s(&body, "serial"));
    let token = bearer(&headers);
    if let Err(e) = ztp_guard(&st, &ip, &serial, "", "callback") {
        return e;
    }
    let conn = st.db.0.lock().unwrap();
    sweep_ztp(&conn);
    let Some(enr) = enrollment_by_serial(&conn, &serial) else {
        ztp_attempt(
            &conn,
            None,
            &serial,
            "",
            &ip,
            "callback",
            "unknown_serial",
            true,
            "",
        );
        return err(StatusCode::UNAUTHORIZED, "invalid serial or callback token");
    };
    let id = enr["id"].as_i64().unwrap_or(0);
    let (stored, used_at, expires_at): (String, Option<i64>, Option<i64>) = conn
        .query_row(
            "SELECT callback_token_hash, callback_used_at, callback_expires_at FROM ztp_enrollments WHERE id=?1",
            rusqlite::params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap_or_default();
    if used_at.is_some() {
        ztp_attempt(
            &conn,
            Some(id),
            &serial,
            "",
            &ip,
            "callback",
            "callback_replay",
            true,
            "",
        );
        return err(StatusCode::GONE, "callback token already used (single-use)");
    }
    if !ztp::verify_bound_token(&serial, &token, &stored) {
        ztp_attempt(
            &conn,
            Some(id),
            &serial,
            "",
            &ip,
            "callback",
            "bad_callback_token",
            true,
            "",
        );
        return err(StatusCode::UNAUTHORIZED, "invalid serial or callback token");
    }
    if expires_at.map(|e| e < db::now()).unwrap_or(true) {
        ztp_attempt(
            &conn,
            Some(id),
            &serial,
            "",
            &ip,
            "callback",
            "callback_expired",
            true,
            "",
        );
        return err(StatusCode::GONE, "callback token expired");
    }
    if s(&body, "status") != "enrolled" {
        ztp_attempt(
            &conn,
            Some(id),
            &serial,
            "",
            &ip,
            "callback",
            "bad_status",
            true,
            &s(&body, "status"),
        );
        return err(StatusCode::BAD_REQUEST, "status must be \"enrolled\"");
    }
    if let Err(e) = ztp_transition(&conn, id, &s(&enr, "state"), "enrolled") {
        return e;
    }
    let now = db::now();
    let _ = conn.execute(
        "UPDATE ztp_enrollments SET callback_used_at=?1, enrolled_at=?1,
         rotation_state='pending_rotation' WHERE id=?2",
        rusqlite::params![now, id],
    );
    ztp_attempt(
        &conn,
        Some(id),
        &serial,
        "",
        &ip,
        "callback",
        "enrolled",
        false,
        "enroll-then-rotate: rotation task pending",
    );
    let collection_enabled = enr["device_id"]
        .as_i64()
        .and_then(|d| device_row(&conn, d))
        .map(|d| d["collection_enabled"].as_i64().unwrap_or(0) == 1)
        .unwrap_or(false);
    Json(json!({"enrollment_id": id, "state": "enrolled",
        "rotation": {"state": "pending_rotation",
            "action": "rotate bootstrap credentials now (suggested: M4 push plan via RunForge); rotation is not automatic"},
        "collection_enabled": collection_enabled,
        "collection_note": "collection remains OFF until an operator explicitly enables it per device"}))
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
        "runforge": runforge_config(&conn),
        "forgewitness": witness_config(&conn),
        "push": {
            "sod_required": setting_i64(&conn, "push_sod_required", 1) == 1,
            "artifact_ttl_secs": setting_i64(&conn, "push_artifact_ttl_secs", 86400),
            "executor": "RunForge only; ForgeCTM never pushes directly",
            "roles": "operator creates/simulates/submits, approver|admin approves (SoD default on), viewer read-only",
        },
        "ztp": ztp_config(&st, &conn),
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
    if let Some(v) = body["push_artifact_ttl_secs"].as_i64() {
        if !(1..=30 * 86400i64).contains(&v) {
            return err(
                StatusCode::BAD_REQUEST,
                "push_artifact_ttl_secs out of range",
            );
        }
        db::set_setting(&conn, "push_artifact_ttl_secs", &v.to_string());
    }
    if let Some(v) = body["push_sod_required"].as_bool() {
        db::set_setting(&conn, "push_sod_required", if v { "1" } else { "0" });
    }
    for (key, min, max) in [
        ("ztp_token_ttl_secs", 10i64, 86400i64),
        ("ztp_claim_ttl_secs", 60, 30 * 86400),
        ("ztp_callback_ttl_secs", 60, 86400),
        ("ztp_rate_limit_per_ip_per_min", 1, 100000),
        ("ztp_rate_limit_global_per_min", 1, 100000),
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
    for key in ["ztp_enabled", "ztp_http_ack_isolated_network"] {
        if let Some(v) = body[key].as_bool() {
            db::set_setting(&conn, key, if v { "1" } else { "0" });
        }
    }
    for key in [
        "runforge_base_url",
        "runforge_project_id",
        "runforge_template_id",
        "runforge_token_ref",
    ] {
        if let Some(v) = body[key].as_str() {
            if key == "runforge_token_ref"
                && !v.is_empty()
                && !v.starts_with("env:")
                && !v.starts_with("file:")
            {
                return err(
                    StatusCode::BAD_REQUEST,
                    "runforge_token_ref must be env:NAME or file:/path (never plaintext token)",
                );
            }
            db::set_setting(&conn, key, v);
        }
    }
    for key in ["forgewitness_base_url", "forgewitness_token_ref"] {
        if let Some(v) = body[key].as_str() {
            if key == "forgewitness_token_ref" && !v.is_empty() {
                if let Err(e) = witness::validate_token_ref(v) {
                    return err(StatusCode::BAD_REQUEST, &e);
                }
            }
            if key == "forgewitness_base_url" {
                if let Err(e) = witness::validate_base_url(v) {
                    return err(StatusCode::BAD_REQUEST, &e);
                }
            }
            db::set_setting(&conn, key, v);
        }
    }
    if let Some(v) = body["forgewitness_timeout_secs"].as_i64() {
        if !(1..=60).contains(&v) {
            return err(StatusCode::BAD_REQUEST, "forgewitness_timeout_secs must be 1..=60");
        }
        db::set_setting(&conn, "forgewitness_timeout_secs", &v.to_string());
    }
    // audit without echoing token_ref value beyond its kind
    let mut audit_body = body.clone();
    if audit_body.get("runforge_token_ref").is_some() {
        audit_body["runforge_token_ref"] = json!("<ref set>");
    }
    if audit_body.get("forgewitness_token_ref").is_some() {
        audit_body["forgewitness_token_ref"] = json!("<env ref set>");
    }
    db::audit(&conn, &a.username, "settings.put", "settings", &audit_body);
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
        "milestone": "M5+forgewitness-adapter", "mode": if st.ui_enabled { "gui+api" } else { "api-only" },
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
        "compliance_latest_by_effective_state": compliance_counts(&conn),
        "compliance_rules": count("SELECT COUNT(*) FROM compliance_rules WHERE enabled=1"),
        "remediation_plans": count("SELECT COUNT(*) FROM remediation_plans"),
        "push_plans_by_state": db::rows_to_json(&conn,
            "SELECT state, COUNT(*) AS n FROM push_plans GROUP BY state", &[]),
        "pending_approvals": count("SELECT COUNT(*) FROM push_plans WHERE state='awaiting_approval'"),
        "active_executions": count("SELECT COUNT(*) FROM push_plan_targets WHERE state IN ('submitted','executing','verifying')"),
        "runforge_configured": runforge_config(&conn)["configured"],
        "forgewitness_configured": witness_config(&conn)["configured"],
        "forgewitness_contract": witness::CONTRACT,
        "ztp_enabled": ztp_config(&st, &conn)["enabled"],
        "ztp_pending_claims": count("SELECT COUNT(*) FROM ztp_enrollments WHERE state='claimed_pending_confirm'"),
        "ztp_enrolled": count("SELECT COUNT(*) FROM ztp_enrollments WHERE state='enrolled'"),
        "ztp_alerts_24h": count(&format!("SELECT COUNT(*) FROM ztp_attempts WHERE alert=1 AND created>{}", db::now() - 86400)),
        "not_yet": ["live ForgeSoT/vault",
                      "real RunForge/device/DHCP verification (fixture-tested only, lab capture owed)"]}),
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
    (
        "GET",
        "/api/compliance/rules",
        "List compliance rules (starter pack = examples)",
    ),
    ("POST", "/api/compliance/rules", "Create compliance rule"),
    ("GET", "/api/compliance/rules/{id}", "Rule + versions"),
    (
        "PUT",
        "/api/compliance/rules/{id}",
        "Update rule (new version on change)",
    ),
    (
        "DELETE",
        "/api/compliance/rules/{id}",
        "Delete rule (history kept)",
    ),
    (
        "POST",
        "/api/compliance/evaluate",
        "Evaluate rules (one device or all)",
    ),
    (
        "GET",
        "/api/compliance/results",
        "Latest results (?device_id=&rule_id=&state=&latest=false)",
    ),
    ("GET", "/api/compliance/runs", "Evaluation run history"),
    (
        "GET",
        "/api/compliance/waivers",
        "Waivers with ACTIVE/EXPIRED/REVOKED state",
    ),
    (
        "POST",
        "/api/compliance/waivers",
        "Create waiver (reason + expiry required)",
    ),
    ("DELETE", "/api/compliance/waivers/{id}", "Revoke waiver"),
    (
        "POST",
        "/api/remediation-plans",
        "Generate advisory remediation plan (never executed)",
    ),
    (
        "GET",
        "/api/remediation-plans",
        "List advisory plans (?device_id=)",
    ),
    (
        "GET",
        "/api/remediation-plans/{id}",
        "One advisory plan (pinned inputs + hash)",
    ),
    (
        "GET",
        "/api/remediation-plans/{id}/export",
        "Redacted advisory plan export (text)",
    ),
    (
        "POST",
        "/api/push-plans",
        "Create hash-pinned push plan (render|remediation source)",
    ),
    ("GET", "/api/push-plans", "List push plans (?state=)"),
    (
        "GET",
        "/api/push-plans/{id}",
        "Push plan detail: targets, timeline, hashes, rollback labels",
    ),
    (
        "GET",
        "/api/push-plans/{id}/manifest",
        "Versioned RunForge handoff manifest(s)",
    ),
    (
        "POST",
        "/api/push-plans/{id}/simulate",
        "Dry-run simulation diff+validation (no device contact)",
    ),
    (
        "POST",
        "/api/push-plans/{id}/request-approval",
        "draft/simulation -> awaiting_approval",
    ),
    (
        "POST",
        "/api/push-plans/{id}/approve",
        "Approve (approver|admin, SoD, simulated-capability ack)",
    ),
    (
        "POST",
        "/api/push-plans/{id}/reject",
        "Reject back to draft (approver|admin)",
    ),
    ("POST", "/api/push-plans/{id}/cancel", "Invalidate plan"),
    (
        "POST",
        "/api/push-plans/{id}/submit",
        "Submit wave to RunForge (pre-push hash re-verify first)",
    ),
    (
        "POST",
        "/api/push-plans/{id}/poll",
        "Poll RunForge, post-check collect, wave gating/abort",
    ),
    (
        "POST",
        "/api/push-plans/{id}/rollback",
        "Create hash-pinned rollback plan (secret-transfer ack)",
    ),
    ("GET", "/api/push-plans/{id}/witness",
     "ForgeWitness attachment: pack pin, verdicts, evidence refs (no raw)"),
    ("POST", "/api/push-plans/{id}/witness/attach",
     "Attach ForgeWitness pack (id/version/hash + intent snapshot pinned; change after approval invalidates)"),
    ("POST", "/api/push-plans/{id}/witness/pre-check",
     "Run ForgeWitness pre-check (gates submit; UNKNOWN/down blocks)"),
    ("POST", "/api/push-plans/{id}/witness/post-check",
     "Run ForgeWitness post-check (gates complete; rollback offered, never auto)"),
    ("POST", "/api/push-plans/{id}/witness/ack",
     "Audited PASS_WITH_WARNINGS ack (approver/admin, SoD, reason required)"),
    ("POST", "/api/push-plans/{id}/witness/detach",
     "Explicit detach escape + re-approval, labelled built-in-gates-only"),
    (
        "GET",
        "/api/executions",
        "Execution history (?plan_id=&device_id=&status=&actor=)",
    ),
    ("GET", "/api/audit", "Audit log with actor"),
    (
        "GET",
        "/api/ztp/status",
        "ZTP endpoint status/transport/counts (M5)",
    ),
    ("GET", "/api/ztp/enrollments", "ZTP enrollments (?state=)"),
    (
        "POST",
        "/api/ztp/enrollments",
        "Pre-register expected device (serial allowlist)",
    ),
    (
        "GET",
        "/api/ztp/enrollments/{id}",
        "Enrollment detail + redacted preview + attempts",
    ),
    (
        "POST",
        "/api/ztp/enrollments/{id}/confirm",
        "Owner-confirm claim; renders+pins bootstrap config",
    ),
    (
        "POST",
        "/api/ztp/enrollments/{id}/reject",
        "Reject pending claim",
    ),
    (
        "POST",
        "/api/ztp/enrollments/{id}/revoke",
        "Revoke enrollment + tokens",
    ),
    (
        "POST",
        "/api/ztp/enrollments/{id}/issue-token",
        "Issue single-use token (shown once; re-delivery needs reconfirm)",
    ),
    (
        "GET",
        "/api/ztp/attempts",
        "ZTP claim attempts (?alerts=true)",
    ),
    (
        "POST",
        "/ztp/v1/claim",
        "DEVICE: claim by serial/MAC (receipt auth, rate-limited)",
    ),
    (
        "POST",
        "/ztp/v1/claim/status",
        "DEVICE: poll claim; token shown once when confirmed",
    ),
    (
        "GET",
        "/ztp/v1/config",
        "DEVICE: fetch bootstrap config once (serial-bound token)",
    ),
    (
        "POST",
        "/ztp/v1/callback",
        "DEVICE: enrolled callback (single-use callback token)",
    ),
];

fn openapi() -> Value {
    let mut paths = serde_json::Map::new();
    for (method, path, summary) in ROUTES {
        let entry = paths.entry(path.to_string()).or_insert_with(|| json!({}));
        entry[method.to_lowercase()] = json!({
            "summary": summary,
            "security": if *path == "/api/auth/login" || *path == "/ztp/v1/claim" || *path == "/ztp/v1/claim/status" { json!([]) } else { json!([{"bearerAuth": []}]) },
            "responses": {"200": {"description": "ok"}, "401": {"description": "unauthenticated"},
                          "403": {"description": "forbidden"}, "422": {"description": "loud validation failure"}}
        });
    }
    json!({"openapi": "3.0.3",
        "info": {"title": "ForgeCTM API", "version": env!("CARGO_PKG_VERSION"),
                 "description": "M5+ForgeWitness adapter (mock/fixture-tested): templates+render+read-only collection+encrypted backup+drift+compliance+advisory remediation+push plans via RunForge (never direct push)+Day-0 ZTP+ForgeWitness pack attach/pre/post gates (forgecheck/1, UNKNOWN blocks, evidence by reference). Operator auth on every /api route except login. GUI is only an API client; same API in serve and serve --no-ui."},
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
    Html(format!("<!doctype html><title>ForgeCTM API</title><style>body{{font-family:system-ui;margin:24px}}table{{border-collapse:collapse}}td{{padding:6px 10px;border-bottom:1px solid #ddd}}</style><h1>ForgeCTM API (M5)</h1><p>Auth: <code>Authorization: Bearer &lt;token&gt;</code> on every route except login. Spec: <code>/api/openapi.json</code></p><table>{rows}</table>")).into_response()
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
        .route("/api/compliance/rules", get(list_rules).post(create_rule))
        .route(
            "/api/compliance/rules/:id",
            get(get_rule).put(update_rule).delete(delete_rule),
        )
        .route("/api/compliance/evaluate", post(evaluate_ep))
        .route("/api/compliance/results", get(list_results))
        .route("/api/compliance/runs", get(list_runs))
        .route(
            "/api/compliance/waivers",
            get(list_waivers).post(create_waiver),
        )
        .route("/api/compliance/waivers/:id", delete(revoke_waiver))
        .route(
            "/api/remediation-plans",
            get(list_plans).post(generate_plan_ep),
        )
        .route("/api/remediation-plans/:id", get(get_plan))
        .route("/api/remediation-plans/:id/export", get(export_plan))
        .route(
            "/api/push-plans",
            get(list_push_plans).post(create_push_plan_ep),
        )
        .route("/api/push-plans/:id", get(get_push_plan))
        .route("/api/push-plans/:id/manifest", get(get_push_manifest))
        .route("/api/push-plans/:id/simulate", post(simulate_push_plan))
        .route(
            "/api/push-plans/:id/request-approval",
            post(request_approval_ep),
        )
        .route("/api/push-plans/:id/approve", post(approve_push_plan))
        .route("/api/push-plans/:id/reject", post(reject_push_plan))
        .route("/api/push-plans/:id/cancel", post(cancel_push_plan))
        .route("/api/push-plans/:id/submit", post(submit_push_plan))
        .route("/api/push-plans/:id/poll", post(poll_push_plan))
        .route("/api/push-plans/:id/rollback", post(rollback_push_plan))
        .route("/api/push-plans/:id/witness", get(witness_get))
        .route("/api/push-plans/:id/witness/attach", post(witness_attach))
        .route(
            "/api/push-plans/:id/witness/pre-check",
            post(|st: State<AppState>, a: Extension<Actor>, p: AxPath<i64>, b: Json<Value>| async move {
                witness_check_ep(st.0, a.0, p.0, "pre", b.0).await
            }),
        )
        .route(
            "/api/push-plans/:id/witness/post-check",
            post(|st: State<AppState>, a: Extension<Actor>, p: AxPath<i64>, b: Json<Value>| async move {
                witness_check_ep(st.0, a.0, p.0, "post", b.0).await
            }),
        )
        .route("/api/push-plans/:id/witness/ack", post(witness_ack_ep))
        .route("/api/push-plans/:id/witness/detach", post(witness_detach))
        .route("/api/executions", get(list_executions))
        .route("/api/audit", get(list_audit))
        .route("/api/ztp/status", get(ztp_status_ep))
        .route(
            "/api/ztp/enrollments",
            get(list_enrollments).post(create_enrollment),
        )
        .route("/api/ztp/enrollments/:id", get(get_enrollment))
        .route("/api/ztp/enrollments/:id/confirm", post(confirm_enrollment))
        .route("/api/ztp/enrollments/:id/reject", post(reject_enrollment))
        .route("/api/ztp/enrollments/:id/revoke", post(revoke_enrollment))
        .route("/api/ztp/enrollments/:id/issue-token", post(issue_token_ep))
        .route("/api/ztp/attempts", get(list_ztp_attempts))
        .layer(middleware::from_fn_with_state(state.clone(), auth_mw));
    Router::new()
        .route("/", get(gui_root))
        .route("/index.html", get(gui_root))
        .merge(api)
        .merge(device_router())
        .with_state(state)
}

/// Device-facing ZTP bootstrap routes: separate namespace, token/
/// receipt auth only — operator sessions/tokens are not accepted
/// here (they simply do not verify), and device tokens do not
/// verify on operator routes.
fn device_router() -> Router<AppState> {
    Router::new()
        .route("/ztp/v1/claim", post(ztp_claim))
        .route("/ztp/v1/claim/status", post(ztp_claim_status))
        .route("/ztp/v1/config", get(ztp_config_ep))
        .route("/ztp/v1/callback", post(ztp_callback))
}

fn admin_cli(args: &[String]) -> i32 {
    if args.first().map(|s| s.as_str()) != Some("create-user") {
        eprintln!("usage: forgectm admin create-user --data-dir D --username U --password P --role admin|operator|approver|viewer");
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
            println!("forgectm {} (M5)", env!("CARGO_PKG_VERSION"));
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
                config_file: arg(&args, "--config-file"),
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
            // Optional HTTPS listener for ZTP bootstrap only.
            let tls_cert = std::env::var("FORGECTM_ZTP_TLS_CERT")
                .ok()
                .filter(|v| !v.is_empty());
            let tls_key = std::env::var("FORGECTM_ZTP_TLS_KEY")
                .ok()
                .filter(|v| !v.is_empty());
            let tls_port: u16 = std::env::var("FORGECTM_ZTP_TLS_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(8643);
            let ztp_tls_status = match (&tls_cert, &tls_key) {
                (Some(_), Some(_)) => format!("configured, listening https://{bind}:{tls_port}/ztp/v1/* (bootstrap routes only)"),
                (None, None) => "not configured (set FORGECTM_ZTP_TLS_CERT + FORGECTM_ZTP_TLS_KEY)".to_string(),
                _ => "MISCONFIGURED: set BOTH FORGECTM_ZTP_TLS_CERT and FORGECTM_ZTP_TLS_KEY".to_string(),
            };
            let state = AppState {
                db,
                ui_enabled,
                backup_key,
                in_flight: Arc::new(std::sync::Mutex::new(HashSet::new())),
                ztp_rate: Arc::new(std::sync::Mutex::new(HashMap::new())),
                ztp_tls: false,
                ztp_tls_status,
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
            if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
                #[allow(deprecated)]
                let _ = rustls::crypto::ring::default_provider().install_default();
                match axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key).await {
                    Ok(cfg) => {
                        let mut tls_state = state.clone();
                        tls_state.ztp_tls = true;
                        let addr: std::net::SocketAddr = format!("{bind}:{tls_port}")
                            .parse()
                            .expect("ztp tls bind addr");
                        eprintln!("[forgectm] ZTP HTTPS bootstrap listener on https://{addr}/ztp/v1/* (device routes only)");
                        tokio::spawn(async move {
                            if let Err(e) = axum_server::bind_rustls(addr, cfg)
                                .serve(
                                    device_router()
                                        .with_state(tls_state)
                                        .into_make_service_with_connect_info::<std::net::SocketAddr>(),
                                )
                                .await
                            {
                                eprintln!("[forgectm] WARNING: ZTP HTTPS listener failed: {e}");
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("[forgectm] WARNING: ZTP TLS cert/key load failed ({e}); HTTPS bootstrap unavailable, HTTP still requires isolated-network acknowledgement");
                    }
                }
            }
            let listener = tokio::net::TcpListener::bind((bind.as_str(), port))
                .await
                .expect("bind failed");
            eprintln!(
                "[forgectm] M5 {} listening on http://{bind}:{port} data={} auth=required ztp={}",
                if ui_enabled {
                    "GUI+API"
                } else {
                    "API only (--no-ui)"
                },
                data_dir.display(),
                state.ztp_tls_status
            );
            axum::serve(
                listener,
                router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .expect("server failed");
        }
        Some(other) => {
            eprintln!("unknown command {other}\nusage: forgectm serve [--no-ui] [--bind A] [--port N] [--data-dir D]\n       forgectm admin create-user --data-dir D --username U --password P --role R\n       forgectm fake-device [--port N] [--config-file F] [--mode ok|auth-fail|slow]  (test fixture, loopback)\n       forgectm version");
            std::process::exit(2);
        }
    }
}
