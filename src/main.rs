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
use forgectm::db::{self, Db};
use forgectm::render;
use forgectm::ui;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone)]
struct AppState {
    db: Arc<Db>,
    ui_enabled: bool,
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
        "note": "M1 standalone records / ForgeSoT-shaped import; no live ForgeSoT connection in M1"})).into_response()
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
    conn.execute(
        "INSERT INTO devices(name,site,country,role,tags_json,vendor,os_family,mgmt_ip,vars_json,source,created,updated)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11)
         ON CONFLICT(name) DO UPDATE SET site=?2,country=?3,role=?4,tags_json=?5,vendor=?6,
           os_family=?7,mgmt_ip=?8,vars_json=?9,source=?10,updated=?11",
        rusqlite::params![name, s(body, "site"), s(body, "country"), s(body, "role"),
            body.get("tags").cloned().unwrap_or(json!([])).to_string(),
            s(body, "vendor"), s(body, "os_family"), s(body, "mgmt_ip"),
            body.get("vars").cloned().unwrap_or(json!({})).to_string(), source, now])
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
    match device_row(&conn, id) {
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
        "note": "ForgeSoT-shaped JSON import only; no live ForgeSoT connection in M1"}))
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
    Json(
        json!({"status": "ok", "service": "forgectm", "version": env!("CARGO_PKG_VERSION"),
        "milestone": "M1", "mode": if st.ui_enabled { "gui+api" } else { "api-only" },
        "gui": st.ui_enabled, "db": "sqlite-wal",
        "templates": count("SELECT COUNT(*) FROM templates"),
        "devices": count("SELECT COUNT(*) FROM devices"),
        "renders": count("SELECT COUNT(*) FROM renders"),
        "capability_matrix_version": capability::matrix()["matrix_version"],
        "not_in_m1": ["collection/backup (M2)", "drift/compliance (M2/M3)",
                      "push via RunForge (M4)", "ZTP (M5)", "live ForgeSoT/RunForge/vault"]}),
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
                 "description": "M1 templates+render. Auth on every route except login. GUI is only an API client; same API in serve and serve --no-ui."},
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
            println!("forgectm {} (M1)", env!("CARGO_PKG_VERSION"));
        }
        Some("admin") => std::process::exit(admin_cli(&args[2..])),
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
            let state = AppState {
                db: Arc::new(db::open(&data_dir)),
                ui_enabled,
            };
            bootstrap(&state);
            let listener = tokio::net::TcpListener::bind((bind.as_str(), port))
                .await
                .expect("bind failed");
            eprintln!(
                "[forgectm] M1 {} listening on http://{bind}:{port} data={} auth=required",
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
            eprintln!("unknown command {other}\nusage: forgectm serve [--no-ui] [--bind A] [--port N] [--data-dir D]\n       forgectm admin create-user --data-dir D --username U --password P --role R\n       forgectm version");
            std::process::exit(2);
        }
    }
}
