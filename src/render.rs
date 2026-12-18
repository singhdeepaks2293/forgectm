//! Rendering, secrets-by-reference, redaction, diff.
//! Contract migrated from intent-to-config (plan v2 section 7):
//! - secrets only as typed references (vault://... + version); plaintext
//!   secret keys/values in variables are rejected actively;
//! - rendered/stored intended config is the REDACTED render + refs;
//! - secret-bearing baseline lines are redacted and non-diffable;
//! - unsupported syntax/features fail loudly, never silent misrender.
//!
//! M1 has no real vault: well-formed refs render as redacted placeholders
//! with resolution_status "reference_only_unresolved_m1"; malformed or
//! unversioned refs fail the render loudly.

use minijinja::{Environment, UndefinedBehavior, Value as MjValue};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

pub fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

// ---------- secrets contract ----------

const FORBIDDEN_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "community",
    "token",
    "api_key",
    "private_key",
    "preshared_key",
    "pre_shared_key",
    "credential",
    "credentials",
    "auth_key",
    "enable_password",
];

pub fn is_secret_ref_obj(v: &Value) -> bool {
    v.as_object()
        .map(|o| {
            (o.contains_key("$secret_ref")
                || o.contains_key("secret_ref")
                || (o.contains_key("ref")
                    && o["ref"]
                        .as_str()
                        .map(|r| r.contains("://"))
                        .unwrap_or(false)))
                && o.len() <= 3
        })
        .unwrap_or(false)
}

fn ref_of(v: &Value) -> (String, Option<Value>) {
    let o = v.as_object().cloned().unwrap_or_default();
    let r = o
        .get("$secret_ref")
        .or_else(|| o.get("secret_ref"))
        .or_else(|| o.get("ref"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    (r, o.get("version").cloned())
}

pub fn valid_ref(r: &str) -> bool {
    // scheme://path, lowercase scheme (intent-to-config SecretReference pattern)
    let Some((scheme, rest)) = r.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .chars()
            .next()
            .map(|c| c.is_ascii_lowercase())
            .unwrap_or(false)
        && scheme
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+.-".contains(c))
        && !rest.is_empty()
        && !rest.contains(char::is_whitespace)
}

pub fn placeholder(r: &str, version: &Value) -> String {
    format!(
        "<redacted:{r}@v{}>",
        version
            .as_u64()
            .map(|n| n.to_string())
            .unwrap_or_else(|| version.as_str().unwrap_or("?").to_string())
    )
}

/// Scan variables for plaintext secrets; collect secret refs.
/// Returns (issues, refs) where refs = [{ref, version, path}].
pub fn scan_variables(vars: &Value) -> (Vec<Value>, Vec<Value>) {
    fn walk(v: &Value, path: &str, issues: &mut Vec<Value>, refs: &mut Vec<Value>) {
        match v {
            Value::Object(o) => {
                if is_secret_ref_obj(v) {
                    let (r, ver) = ref_of(v);
                    if !valid_ref(&r) {
                        issues.push(json!({"code":"invalid_secret_ref","path":path,
                            "message":format!("secret reference {r:?} is not scheme://path"),
                            "fix_hint":"use {\"$secret_ref\":\"vault://path\",\"version\":N}"}));
                    } else if ver.is_none() {
                        issues.push(json!({"code":"unversioned_secret_ref","path":path,
                            "message":"secret reference has no version; reproducibility requires a pinned version",
                            "fix_hint":"add \"version\": N"}));
                    } else {
                        refs.push(json!({"ref":r,"version":ver,"path":path,
                            "resolution_status":"reference_only_unresolved_m1"}));
                    }
                    return;
                }
                for (k, val) in o {
                    let child = format!("{path}/{k}");
                    if FORBIDDEN_KEYS.contains(&k.to_lowercase().as_str())
                        && val.as_str().map(|s| !s.is_empty()).unwrap_or(false)
                    {
                        issues.push(json!({"code":"plaintext_secret","path":child,
                            "message":format!("inline credential in field {k:?} is forbidden"),
                            "fix_hint":"use {\"$secret_ref\":\"vault://...\",\"version\":N}"}));
                    }
                    walk(val, &child, issues, refs);
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    walk(x, &format!("{path}/{i}"), issues, refs);
                }
            }
            Value::String(s)
                if (s.starts_with("$9$")
                    || s.starts_with("$1$")
                    || s.starts_with("$5$")
                    || s.starts_with("$6$")
                    || s.contains("PRIVATE KEY-----")) =>
            {
                issues.push(json!({"code":"plaintext_secret","path":path,
                        "message":"value looks like a materialized secret/hash",
                        "fix_hint":"reference the secret by vault path instead"}));
            }
            _ => {}
        }
    }
    let (mut i, mut r) = (vec![], vec![]);
    walk(vars, "", &mut i, &mut r);
    (i, r)
}

/// Replace secret-ref objects with redacted placeholder strings (for render
/// context and for the stored variable snapshot).
pub fn redact_variables(vars: &Value) -> Value {
    match vars {
        Value::Object(_) if is_secret_ref_obj(vars) => {
            let (r, ver) = ref_of(vars);
            Value::String(placeholder(&r, &ver.unwrap_or(json!("?"))))
        }
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| (k.clone(), redact_variables(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(redact_variables).collect()),
        other => other.clone(),
    }
}

/// Deep-merge b over a (objects merge recursively, everything else replaces).
pub fn deep_merge(a: Value, b: Value) -> Value {
    match (a, b) {
        (Value::Object(mut x), Value::Object(y)) => {
            for (k, v) in y {
                let merged = match x.remove(&k) {
                    Some(old) => deep_merge(old, v),
                    None => v,
                };
                x.insert(k, merged);
            }
            Value::Object(x)
        }
        (_, b) => b,
    }
}

// ---------- baseline redaction / non-diffable (migrated rules, simplified) ----------

pub fn redact_config_line(line: &str) -> String {
    if line.contains("<redacted:") || line.contains("<redacted>") {
        return line.to_string(); // already a redacted placeholder
    }
    let mut out = line.to_string();
    // hash material anywhere
    for pat in ["$9$", "$1$", "$5$", "$6$"] {
        while let Some(i) = out.find(pat) {
            let end = out[i..]
                .find(char::is_whitespace)
                .map(|j| i + j)
                .unwrap_or(out.len());
            out.replace_range(i..end, "<redacted>");
        }
    }
    let lower = out.to_lowercase();
    let keep_prefix = |out: &str, marker: &str| -> Option<String> {
        lower.find(marker).map(|i| {
            let head = &out[..i + marker.len()];
            let tail = out[i + marker.len()..].trim_start();
            // keep a trailing ro/rw style suffix for community lines
            let suffix = tail
                .split_whitespace()
                .nth(1)
                .filter(|s| ["ro", "rw", "RO", "RW", "read-only", "read-write"].contains(s))
                .map(|s| format!(" {s}"))
                .unwrap_or_default();
            format!("{head} <redacted>{suffix}")
        })
    };
    for marker in [
        "snmp-server community",
        "snmp community",
        "plain-text-password",
        "encrypted-password",
        "key-string",
        "pre-shared-key",
        "preshared-key",
        "shared-secret",
        "authentication-key",
        "crypto isakmp key",
        "isakmp key",
    ] {
        if let Some(r) = keep_prefix(&out, marker) {
            return r;
        }
    }
    if lower.contains("enable secret") || lower.contains("enable password") {
        let kind = if lower.contains("enable secret") {
            "enable secret"
        } else {
            "enable password"
        };
        return format!("{kind} <redacted>");
    }
    // username X ... secret/password ...
    if lower.trim_start().starts_with("username ") {
        let words: Vec<&str> = out.split_whitespace().collect();
        if words.len() > 2
            && words
                .iter()
                .any(|w| ["secret", "password"].contains(&w.to_lowercase().as_str()))
        {
            return format!("username {} secret <redacted>", words[1]);
        }
    }
    // secret|password <type digit> <value>
    let words: Vec<&str> = out.split_whitespace().collect();
    for w in windows3(&words) {
        if ["secret", "password"].contains(&w.0.to_lowercase().as_str())
            && w.1.len() == 1
            && "05789".contains(w.1)
        {
            return out.replace(
                &format!("{} {} {}", w.0, w.1, w.2),
                &format!("{} {} <redacted>", w.0, w.1),
            );
        }
    }
    out
}

fn windows3<'a>(w: &[&'a str]) -> Vec<(&'a str, &'a str, &'a str)> {
    w.windows(3).map(|x| (x[0], x[1], x[2])).collect()
}

pub fn is_non_diffable_line(line: &str) -> bool {
    let l = line.to_lowercase();
    [
        "snmp-server community",
        "snmp community",
        "plain-text-password",
        "encrypted-password",
        "enable secret",
        "enable password",
        "key-string",
        "pre-shared-key",
        "preshared-key",
        "shared-secret",
        "authentication-key",
        "crypto isakmp key",
        "$9$",
        "$1$",
        "$5$",
        "$6$",
        "<redacted:",
    ]
    .iter()
    .any(|m| l.contains(m))
        || (l.trim_start().starts_with("username ")
            && (l.contains(" secret") || l.contains(" password")))
}

pub fn redact_config(text: &str) -> String {
    text.lines()
        .map(redact_config_line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Line diff (LCS) over redacted text; secret-bearing lines are reported as
/// non-diffable presence notes, never value-compared.
pub fn diff_configs(baseline: &str, intended: &str) -> Value {
    let b: Vec<String> = baseline.lines().map(redact_config_line).collect();
    let i: Vec<String> = intended.lines().map(redact_config_line).collect();
    let (n, m) = (b.len(), i.len());
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for x in (0..n).rev() {
        for y in (0..m).rev() {
            dp[x][y] = if b[x] == i[y] {
                dp[x + 1][y + 1] + 1
            } else {
                dp[x + 1][y].max(dp[x][y + 1])
            };
        }
    }
    let (mut x, mut y) = (0, 0);
    let (mut lines, mut added, mut removed, mut nondiff) = (vec![], 0, 0, 0);
    while x < n && y < m {
        if b[x] == i[y] {
            if is_non_diffable_line(&b[x]) {
                nondiff += 1;
            }
            lines.push(json!({"type":"context","text":b[x]}));
            x += 1;
            y += 1;
        } else if dp[x + 1][y] >= dp[x][y + 1] {
            if is_non_diffable_line(&b[x]) {
                nondiff += 1;
                lines.push(json!({"type":"non_diffable","text":b[x],
                    "note":"secret-bearing line: presence noted, value not compared"}));
            } else {
                removed += 1;
                lines.push(json!({"type":"remove","text":b[x]}));
            }
            x += 1;
        } else {
            if is_non_diffable_line(&i[y]) {
                nondiff += 1;
                lines.push(json!({"type":"non_diffable","text":i[y],
                    "note":"secret-bearing line: presence noted, value not compared"}));
            } else {
                added += 1;
                lines.push(json!({"type":"add","text":i[y]}));
            }
            y += 1;
        }
    }
    while x < n {
        removed += 1;
        lines.push(json!({"type":"remove","text":b[x]}));
        x += 1;
    }
    while y < m {
        added += 1;
        lines.push(json!({"type":"add","text":i[y]}));
        y += 1;
    }
    json!({"added":added,"removed":removed,"non_diffable_lines":nondiff,
           "identical": added == 0 && removed == 0, "lines":lines,
           "baseline_hash": sha256_hex(baseline), "intended_hash": sha256_hex(intended)})
}

// ---------- template engine (minijinja, documented subset) ----------

pub const SUPPORTED_FILTERS: &[&str] = &[
    // minijinja built-ins we document as supported
    "abs",
    "attr",
    "batch",
    "capitalize",
    "default",
    "d",
    "dictsort",
    "escape",
    "e",
    "filesizeformat",
    "first",
    "float",
    "forceescape",
    "groupby",
    "indent",
    "int",
    "items",
    "join",
    "last",
    "length",
    "count",
    "list",
    "lower",
    "map",
    "max",
    "min",
    "pprint",
    "reject",
    "rejectattr",
    "replace",
    "reverse",
    "round",
    "safe",
    "select",
    "selectattr",
    "slice",
    "sort",
    "split",
    "string",
    "striptags",
    "sum",
    "title",
    "tojson",
    "trim",
    "truncate",
    "unique",
    "upper",
    "urlencode",
    "wordcount",
    "wordwrap",
    // ForgeCTM native ipaddr family
    "ipaddr",
    "ip_address",
    "ip_netmask",
    "ip_network",
    "ip_prefixlen",
    "ip_host",
    "ip_broadcast",
];

fn parse_cidr(s: &str) -> Result<(Ipv4Addr, u8), String> {
    let (ip, pfx) = match s.split_once('/') {
        Some((a, b)) => (
            a,
            b.parse::<u8>()
                .map_err(|_| format!("bad prefix in {s:?}"))?,
        ),
        None => (s, 32),
    };
    if pfx > 32 {
        return Err(format!("prefix /{pfx} out of range in {s:?}"));
    }
    Ok((
        ip.parse::<Ipv4Addr>()
            .map_err(|_| format!("not an IPv4 address: {s:?}"))?,
        pfx,
    ))
}
fn mask(pfx: u8) -> u32 {
    if pfx == 0 {
        0
    } else {
        u32::MAX << (32 - pfx)
    }
}

fn ip_filter(kind: &str, value: &str, arg: Option<i64>) -> Result<String, String> {
    let (ip, pfx) = parse_cidr(value)?;
    let ipn = u32::from(ip);
    Ok(match kind {
        "ip_address" => ip.to_string(),
        "ip_netmask" => Ipv4Addr::from(mask(pfx)).to_string(),
        "ip_network" => format!("{}/{pfx}", Ipv4Addr::from(ipn & mask(pfx))),
        "ip_prefixlen" => pfx.to_string(),
        "ip_broadcast" => Ipv4Addr::from(ipn | !mask(pfx)).to_string(),
        "ip_host" => {
            let n = arg.ok_or("ip_host needs an index, e.g. |ip_host(1)")?;
            if n < 0 {
                return Err("ip_host index must be >= 0".into());
            }
            Ipv4Addr::from((ipn & mask(pfx)).wrapping_add(n as u32)).to_string()
        }
        "ipaddr" => value.to_string(), // validated above; Ansible-style query arg unsupported
        _ => return Err(format!("unknown ip filter {kind}")),
    })
}

#[derive(Debug)]
pub struct RenderOutcome {
    pub text: String,
    pub secret_refs: Vec<Value>,
}

/// Pre-scan for unsupported constructs so failure is loud and explained,
/// not a silent misrender. Returns issues (empty = ok).
pub fn scan_template(body: &str) -> Vec<Value> {
    let mut issues = vec![];
    for kw in ["extends", "include", "import", "from"] {
        if body.contains(&format!("{{% {kw}")) || body.contains(&format!("{{%{kw}")) {
            issues.push(json!({"code":"unsupported_syntax",
                "message":format!("{{% {kw} %}} is outside the ForgeCTM supported subset (single-file templates in M1)"),
                "fix_hint":"inline the content or split into separate templates"}));
        }
    }
    // filter names: |name
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'|' && (i == 0 || bytes[i - 1] != b'|') {
            let rest = &body[i + 1..];
            let name: String = rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() && !SUPPORTED_FILTERS.contains(&name.as_str()) {
                issues.push(json!({"code":"unsupported_filter",
                    "message":format!("filter |{name} is not in the documented supported subset"),
                    "fix_hint":"see docs/TEMPLATE-SUBSET.md; unsupported filters fail loudly"}));
            }
            i += 1 + name.len();
        } else {
            i += 1;
        }
    }
    if body.contains("$9$") || body.contains("PRIVATE KEY-----") {
        issues.push(json!({"code":"plaintext_secret",
            "message":"template body contains materialized secret/hash material",
            "fix_hint":"use secret(\"vault://path\", version=N)"}));
    }
    issues
}

fn make_env(refs: Arc<Mutex<Vec<Value>>>) -> Environment<'static> {
    let mut env = Environment::new();
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    for kind in [
        "ipaddr",
        "ip_address",
        "ip_netmask",
        "ip_network",
        "ip_prefixlen",
        "ip_host",
        "ip_broadcast",
    ] {
        env.add_filter(kind, move |v: MjValue, arg: Option<i64>|
            -> Result<String, minijinja::Error> {
            let s = v.to_string();
            if kind == "ipaddr" && arg.is_some() {
                return Err(minijinja::Error::new(minijinja::ErrorKind::InvalidOperation,
                    "ipaddr(query) is unsupported; use ip_address/ip_network/ip_netmask/ip_prefixlen/ip_host"));
            }
            ip_filter(kind, &s, arg).map_err(|e| minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation, e))
        });
    }
    let refs2 = refs.clone();
    env.add_function(
        "secret",
        move |r: String, kwargs: minijinja::value::Kwargs| -> Result<String, minijinja::Error> {
            let version: Option<Value> = kwargs
                .get::<Option<MjValue>>("version")
                .ok()
                .flatten()
                .map(|v| serde_json::to_value(&v).unwrap_or(Value::Null));
            if !valid_ref(&r) {
                return Err(minijinja::Error::new(
                    minijinja::ErrorKind::InvalidOperation,
                    format!("secret reference {r:?} is not scheme://path — render refused"),
                ));
            }
            let Some(version) = version else {
                return Err(minijinja::Error::new(
                    minijinja::ErrorKind::InvalidOperation,
                    format!("secret({r:?}) has no version= — unversioned refs fail loudly"),
                ));
            };
            refs2.lock().unwrap().push(json!({"ref":r,"version":version,
            "resolution_status":"reference_only_unresolved_m1"}));
            Ok(placeholder(&r, &version))
        },
    );
    env
}

/// Render with strict undefined. `vars` must already be secret-scanned;
/// secret-ref objects are redacted here before they reach the template.
pub fn render_template(body: &str, vars: &Value) -> Result<RenderOutcome, Vec<Value>> {
    let scan = scan_template(body);
    if !scan.is_empty() {
        return Err(scan);
    }
    let (issues, mut refs) = scan_variables(vars);
    if !issues.is_empty() {
        return Err(issues);
    }
    let collected = Arc::new(Mutex::new(Vec::new()));
    let env = make_env(collected.clone());
    let tmpl = env.template_from_str(body).map_err(|e| {
        vec![json!({
        "code":"template_syntax","message":e.to_string(),
        "fix_hint":"fix template syntax; see docs/TEMPLATE-SUBSET.md"})]
    })?;
    let ctx = MjValue::from_serialize(redact_variables(vars));
    let text = tmpl.render(ctx).map_err(|e| {
        vec![json!({
        "code":"render_failed","message":e.to_string(),
        "fix_hint":"missing variables and bad values fail loudly; check variable layers"})]
    })?;
    refs.extend(collected.lock().unwrap().iter().cloned());
    // dedup refs by ref+version
    let mut seen = BTreeSet::new();
    refs.retain(|r| seen.insert(format!("{}@{}", r["ref"], r["version"])));
    Ok(RenderOutcome {
        text: redact_config(&text),
        secret_refs: refs,
    })
}

/// Validation without rendering a device: syntax, undeclared variables vs
/// supplied vars, secret refs, unsupported constructs.
pub fn validate_template(body: &str, vars: &Value) -> Value {
    let mut issues = scan_template(body);
    let (var_issues, refs) = scan_variables(vars);
    issues.extend(var_issues);
    let env = make_env(Arc::new(Mutex::new(Vec::new())));
    let (syntax_valid, undeclared) = match env.template_from_str(body) {
        Ok(t) => {
            let undeclared: Vec<String> = t.undeclared_variables(true).into_iter().collect();
            (true, undeclared)
        }
        Err(e) => {
            issues.push(json!({"code":"template_syntax","message":e.to_string()}));
            (false, vec![])
        }
    };
    let provided: BTreeSet<String> = vars
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    // secret() is a function, not a variable
    let missing: Vec<String> = undeclared
        .iter()
        .filter(|v| !provided.contains(*v) && v.as_str() != "secret")
        .cloned()
        .collect();
    for m in &missing {
        issues.push(json!({"code":"missing_variable",
            "message":format!("variable {m:?} is used but not provided by any layer"),
            "fix_hint":"set it in global/site/role/device variables"}));
    }
    json!({"syntax_valid": syntax_valid, "undeclared_variables": undeclared,
           "missing_variables": missing, "secret_refs": refs,
           "issues": issues, "valid": syntax_valid && issues.is_empty()})
}

pub fn render_context(device: &Value, merged_vars: Value) -> Value {
    let mut base = json!({"device": device});
    base = deep_merge(base, merged_vars);
    // device identity always wins for the `device` key itself
    base["device"] = device.clone();
    base
}
